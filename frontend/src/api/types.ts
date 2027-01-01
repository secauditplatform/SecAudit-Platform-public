export interface RemediationSuggestion {
  source_run_id: number;
  source_job_id: number;
  source_job_name: string;
  profile_id: number;
  profile_name: string;
  host_ids: number[];
  failed_count: number;
  failed_checks: Array<{
    host_id: number;
    host_name?: string | null;
    rule_tech_name: string;
    status: string;
    message?: string | null;
  }>;
  remediation_scripts: Array<{
    id: number;
    name: string;
    execution_type: string;
  }>;
  suggested_name: string;
  default_execution_type: string;
  default_remediation_script_id: number | null;
}

export interface RemediationFromRunResult {
  remediation_job_id: number;
  remediation_run_id: number | null;
  baseline_run_id: number | null;
  source_run_id: number;
  source_job_id: number;
  approval_pending?: boolean;
}

export interface RemediationWorkflow {
  source_run_id: number;
  source_job_id: number | null;
  remediation_job_id: number;
  remediation_run_id: number | null;
  reaudit_run_id: number | null;
  reaudit_completed: boolean;
  check_mode?: boolean;
  auto_recheck_failed?: boolean;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  offset: number;
  limit: number;
}

export interface Category {
  id: number;
  name: string;
  slug: string;
  category_type: string;
  description?: string;
  parent_id?: number;
}

export interface Profile {
  id: number;
  profile_name: string;
  version: string;
  summary?: string;
  category_id?: number;
  category_name?: string;
  package_path?: string | null;
  source_format?: "custom" | "xccdf" | string;
  profile_family?: string | null;
  scap_profile_id?: string | null;
  profile_title?: string | null;
  benchmark_ref?: string | null;
  os_name?: string | null;
  os_version?: string | null;
  os_vendor?: string | null;
  package_version?: string | null;
  needs_update?: boolean;
  is_active: boolean;
  created_at?: string;
  rules_count?: number;
  audit_scripts_count?: number;
  remediation_scripts_count?: number;
  variable_schema?: ProfileVariable[];
}

export interface ProfileVariable {
  name: string;
  type: "int" | "string" | "bool" | "enum";
  default: string | number | boolean;
  min?: number | null;
  max?: number | null;
  enum?: string[] | null;
  description?: string;
  requirement_ids?: string[];
  xccdf_value_id?: string | null;
}

export interface HostsSummary {
  total: number;
  active: number;
  inactive: number;
}

export interface PreflightCheckResult {
  name: string;
  status: "ok" | "fail" | "skip";
  detail?: string | null;
}

export interface PreflightProbeResponse {
  ok: boolean;
  target: string;
  credential_id?: number | null;
  platform?: string | null;
  checks: PreflightCheckResult[];
  duration_ms: number;
  error?: string | null;
}

export interface JobPreflightStatus {
  task_id: string;
  status: "pending" | "ready" | "failed";
  error?: string | null;
  probes: PreflightProbeResponse[];
  applicability?: {
    rules_count: number;
    hosts_applicable: number;
    hosts_inapplicable: number;
    hosts?: ProfileApplicabilityHost[];
  } | null;
}

export interface ProfileApplicabilityHost {
  host_id: number;
  host_name: string;
  os_type?: string | null;
  applicable: boolean;
  reason?: string | null;
}

export interface ProfileApplicability {
  profile_id: number;
  profile_name: string;
  profile_platform: string;
  rules_count: number;
  hosts_total: number;
  hosts_applicable: number;
  hosts_inapplicable: number;
  hosts: ProfileApplicabilityHost[];
}

export interface ProfileDependencies {
  jobs: number;
  remediation_jobs: number;
  waivers: number;
  playbooks: number;
  job_runs: number;
  check_results: number;
  remediation_runs: number;
  active_runs: number;
}

export interface ProfileDeleteOptions {
  delete_playbooks?: boolean;
  delete_jobs?: boolean;
  delete_reports?: boolean;
  cascade?: boolean;
}

export interface ProfilesBulkActionResult {
  succeeded: number[];
  failed: Array<{
    profile_id: number;
    message: string;
    code?: string | null;
    dependencies?: ProfileDependencies | null;
  }>;
}

export interface ProfileSyncResult {
  profile: Profile;
  updated: boolean;
}

export interface ProfilesCatalogEntry {
  package_path: string;
  profile_name: string;
  version: string;
  summary?: string | null;
  profile_family: string;
  category_slug: string;
  benchmark_ref?: string | null;
  platform: string;
  os_name?: string | null;
  os_version?: string | null;
  os_vendor?: string | null;
  imported: boolean;
  profile_id?: number | null;
  imported_version?: string | null;
  is_latest?: boolean;
  update_available?: boolean;
}

export interface ProfilesCatalogSyncStatus {
  enabled: boolean;
  interval_seconds: number;
  update_existing: boolean;
  mount_path: string;
  mount_available: boolean;
  pending_imports: number;
  pending_updates: number;
  last_run_at?: string | null;
  last_run_skipped: boolean;
  last_run_skip_reason?: string | null;
  last_imported_count: number;
  last_updated_count: number;
  last_skipped_count: number;
  last_error_count: number;
}

export interface ScapProfilePreview {
  profile_id: string;
  title: string;
  description?: string;
  benchmark_title: string;
  profile_family: string;
}

export interface ProfilesBulkImportResult {
  imported: Profile[];
  skipped: string[];
  errors: Array<{ package_path: string; message: string }>;
}

export interface InterpreterRule {
  id: number;
  regex: string;
  extraction_type: string;
  tech_name: string;
}

export interface CheckScript {
  id: number;
  name: string;
  execution_type: string;
  script_file: string;
  script_kind?: "audit" | "remediation" | "remediation_backup" | "remediation_restore";
  is_primary?: boolean;
  description?: string | null;
  interpreter_rules: InterpreterRule[];
}

export interface ProfileDetail extends Profile {
  check_scripts: CheckScript[];
  remediation_scripts?: CheckScript[];
  remediation_backup_scripts?: CheckScript[];
  remediation_restore_scripts?: CheckScript[];
}

export type RemediationRisk = "safe" | "service_restart" | "reboot_required";

export interface ProfileRule {
  num: string | null;
  tech_name: string;
  requirement_id: string;
  title?: string | null;
  explanation?: string | null;
  impact?: string | null;
  scope?: string | null;
  backup_paths?: string[] | null;
  check_script?: string | null;
  scap_rule_id?: string | null;
  criticality?: string | null;
  remediation_risk?: RemediationRisk | null;
}

export interface ProfileRuleUpdate {
  title?: string | null;
  explanation?: string | null;
  impact?: string | null;
  scope?: string | null;
  backup_paths?: string | null;
  remediation_risk?: RemediationRisk | null;
}

export interface ProfileRuleChangelogEntry {
  id: string;
  at: string;
  actor?: string | null;
  requirement_id: string;
  profile_version_before?: string | null;
  profile_version_after?: string | null;
  changes: Record<string, { from?: string | null; to?: string | null }>;
}

export interface ProfileRuleUpdateResult {
  rule: ProfileRule;
  profile_version: string;
  changelog_entry: ProfileRuleChangelogEntry;
}

export interface ProfileVersion {
  id: number;
  profile_id: number;
  number: number;
  label?: string | null;
  enabled_count: number;
  is_active: boolean;
  created_by?: string | null;
  created_at: string;
}

export interface ProfileVersionDetail extends ProfileVersion {
  requirement_ids: string[];
  variable_values?: Record<string, string | number | boolean> | null;
  script_snapshot?: Record<string, string> | null;
}

export interface ProfileVersionDependencies {
  jobs: number;
  job_runs: number;
  check_results: number;
  active_runs: number;
}

export interface CheckScriptContent {
  script_file: string;
  content: string;
}

export interface CheckScriptVersion {
  id: number;
  sha256: string;
  source: string;
  created_by?: string | null;
  created_at: string;
}

export interface CheckScriptVersionList {
  versions: CheckScriptVersion[];
  current_sha256?: string | null;
}

export interface CheckScriptVersionContent {
  id: number;
  sha256: string;
  content: string;
}

export interface Credential {
  id: number;
  name: string;
  credential_type: string;
  username?: string;
  service_username?: string | null;
  become_method?: string | null;
  become_username?: string | null;
  snmp_priv_protocol?: string | null;
  winrm_auth?: string | null;
  has_service_secret?: boolean;
  has_become_password?: boolean;
  description?: string;
  created_at: string;
}

export type UserRole = "admin" | "operator" | "auditor" | "security_approver";

export interface PlatformUser {
  id: number;
  username: string;
  email: string;
  full_name?: string | null;
  role: UserRole;
  access_sites?: string[];
  access_environments?: string[];
  access_tags?: string[];
  is_active: boolean;
  mfa_enabled?: boolean;
  created_at: string;
}

export type ApiKeyScope = "jobs:run" | "reports:read" | "inventory:scan";

export interface ApiKey {
  id: number;
  name: string;
  key_prefix: string;
  scopes: string[];
  created_by?: string | null;
  created_at: string;
  last_used_at?: string | null;
  expires_at?: string | null;
  revoked_at?: string | null;
  is_active: boolean;
}

export interface ApiKeyCreated extends ApiKey {
  secret: string;
}

export type NotificationChannelType = "email" | "webhook" | "slack" | "teams" | "telegram" | "siem";
export type NotificationEventType =
  | "run_failed"
  | "run_completed"
  | "run_stale"
  | "dispatch_failed"
  | "worker_heartbeat_stale"
  | "worker_heartbeat_recovered"
  | "compliance_regressed"
  | "waiver_expiring"
  | "audit_event"
  | "audit_failed"
  | "finding_failed"
  | "finding_regressed"
  | "finding_resolved"
  | "inventory_host_new"
  | "inventory_port_new";

export interface NotificationChannel {
  id: number;
  name: string;
  channel_type: NotificationChannelType;
  is_active: boolean;
  events: NotificationEventType[];
  config_json?: Record<string, unknown> | null;
  owner_sub?: string | null;
  has_secret: boolean;
  created_at: string;
  updated_at: string;
}

export interface NotificationTestResponse {
  sent: number;
  skipped: number;
  errors: string[];
}

export type ScheduledReportFormat = "html" | "pdf" | "both";
export type ScheduledReportDelivery = "email" | "s3";

export interface ScheduledReport {
  id: number;
  name: string;
  job_id: number | null;
  scope_site?: string | null;
  scope_environment?: string | null;
  profile_id?: number | null;
  cron_expression: string;
  is_active: boolean;
  report_format: ScheduledReportFormat;
  delivery_type: ScheduledReportDelivery;
  config_json?: Record<string, unknown> | null;
  has_secret: boolean;
  last_delivered_at?: string | null;
  last_delivered_run_id?: number | null;
  created_at: string;
  updated_at: string;
}

export interface ScheduledReportDeliverResponse {
  delivered: boolean;
  reason?: string | null;
  run_id?: number | null;
  delivery_type?: string | null;
  attachments?: string[];
  locations?: string[];
  delivered_at?: string | null;
}

export type PlaybookKind = "user" | "compliance_template";

export interface Playbook {
  id: number;
  name: string;
  description?: string;
  content: string;
  scope?: OperationsScope;
  platform?: "linux" | "windows" | "unix" | "network";
  kind?: PlaybookKind;
  version?: string;
  profile_id?: number | null;
  profile_name?: string | null;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface PlaybookChangelogEntry {
  id: string;
  at: string;
  actor?: string | null;
  playbook_version_before?: string | null;
  playbook_version_after?: string | null;
  changes: Record<string, { from?: string | null; to?: string | null }>;
}

export interface PlaybookContentUpdateResult {
  playbook: Playbook;
  playbook_version: string;
  changelog_entry: PlaybookChangelogEntry;
}

export interface HostLinkedCredential {
  id: number;
  name: string;
  credential_type: "ssh_password" | "ssh_key" | "winrm";
  username?: string | null;
}

export type HostCriticality = "low" | "medium" | "high" | "critical";

export interface HostCsvImportResult {
  apply: boolean;
  created: number;
  updated: number;
  unchanged: number;
  truncated: boolean;
  rejected: { row: number; reason: string }[];
}

export type NetworkVendor =
  | "cisco_ios"
  | "cisco_nxos"
  | "cisco_asa"
  | "juniper_junos"
  | "arista_eos"
  | "huawei"
  | "h3c"
  | "fortinet"
  | "palo_alto"
  | "check_point"
  | "eltex"
  | "mikrotik"
  | "usergate"
  | "continent"
  | "qtech"
  | "generic";

export interface Host {
  id: number;
  name: string;
  hostname: string;
  port: number;
  os_type?: string;
  site?: string | null;
  environment?: string | null;
  criticality?: HostCriticality | null;
  network_vendor?: NetworkVendor | null;
  network_transport?: string | null;
  os_family?: string | null;
  credential_id?: number | null;
  credential_ids?: number[];
  linked_credentials?: HostLinkedCredential[];
  /** Execution zone: set = a relay worker in that segment runs this host's checks. */
  zone?: string | null;
  is_active: boolean;
  power_state?: string | null;
  tags?: string[];
  owner_sub?: string | null;
  ssh_host_key_fingerprint?: string | null;
}

export interface HostHistory {
  profiles: { id: number; name: string }[];
  rules: string[];
  runs: {
    id: number;
    job_id: number;
    job_name: string;
    profile_id: number | null;
    profile_name: string | null;
    status: string;
    at: string;
    pass_count: number;
    fail_count: number;
    job_scope: string;
    job_platform: string;
  }[];
  timeline: { at: string; job_run_id: number; status: string; waived: boolean }[];
}

export interface AuditFlowCredential {
  id: number;
  label: string;
  credential_type: "ssh_password" | "ssh_key" | "winrm";
  username: string;
  skip_become?: boolean;
}

export interface AuditFlowHost {
  id: number;
  ip_address: string;
  hostname?: string | null;
  platform?: string | null;
  os_guess?: string | null;
  open_ports: number[];
  credential_id?: number | null;
  credential_label?: string | null;
  profile_id?: number | null;
  profile_name?: string | null;
  confidence: number;
  alternatives: Array<{ profile_id: number; profile_name: string; confidence: number }>;
  extra_profiles?: Array<{ profile_id: number; profile_name: string; confidence: number; selected?: boolean }>;
  extra_checks?: Array<{
    profile_id?: number;
    profile_name?: string;
    job_run_id?: number | null;
    job_status?: string | null;
    passed?: number;
    failed?: number;
    total_checks?: number;
    compliance_percent?: number;
  }>;
  check_summary?: {
    job_run_id?: number;
    job_status?: string | null;
    passed?: number;
    failed?: number;
    total_checks?: number;
    compliance_percent?: number;
    error_message?: string | null;
  } | null;
  selected: boolean;
  skip_reason?: string | null;
  skip_detail?: string | null;
  job_run_id?: number | null;
  ephemeral_host_id?: number | null;
  inventory_reused?: boolean;
  ssh_host_key_fingerprint?: string | null;
  match_hints?: Array<{
    code: string;
    detail: string;
    profile_id?: number;
    confidence?: number;
  }>;
}

export interface AuditFlowRun {
  id: number;
  status: string;
  targets: string[];
  error_message?: string | null;
  hosts_found: number;
  save_to_inventory?: boolean;
  template_id?: number | null;
  started_at?: string | null;
  finished_at?: string | null;
  created_at: string;
  hosts: AuditFlowHost[];
  credentials?: AuditFlowCredential[];
  progress?: {
    phase?: string | null;
    target?: string | null;
    address?: string | null;
  } | null;
}

export interface AuditFlowTemplateCredential {
  label: string;
  credential_type: "ssh_password" | "ssh_key" | "winrm";
  username: string;
  service_username?: string | null;
  has_secret?: boolean;
  has_service_secret?: boolean;
  skip_become?: boolean;
}

export interface AuditFlowInventoryScope {
  tags: string[];
  site?: string | null;
}

export interface AuditFlowTemplate {
  id: number;
  name: string;
  description?: string | null;
  targets: string[];
  inventory_scope?: AuditFlowInventoryScope | null;
  credentials: AuditFlowTemplateCredential[];
  save_to_inventory: boolean;
  cron_expression?: string | null;
  is_scheduled: boolean;
  auto_execute: boolean;
  last_scheduled_at?: string | null;
  is_active: boolean;
  owner_sub?: string | null;
  created_at: string;
  updated_at: string;
}

export type AuditFlowInventoryChange = "appeared" | "disappeared" | "unchanged" | "changed";

export interface AuditFlowInventoryDriftHost {
  change: AuditFlowInventoryChange;
  ip_address: string;
  hostname?: string | null;
  ssh_host_key_fingerprint?: string | null;
  os_guess?: string | null;
  profile_id?: number | null;
  profile_name?: string | null;
  left_run_id?: number | null;
  right_run_id?: number | null;
  left_os_guess?: string | null;
  right_os_guess?: string | null;
  left_profile_name?: string | null;
  right_profile_name?: string | null;
}

export interface AuditFlowInventoryDriftSummary {
  left_run_id: number;
  right_run_id: number;
  left_hosts: number;
  right_hosts: number;
  appeared: number;
  disappeared: number;
  unchanged: number;
  changed: number;
}

export interface AuditFlowInventoryDriftReport {
  summary: AuditFlowInventoryDriftSummary;
  items: AuditFlowInventoryDriftHost[];
}

export interface DynamicHostFilter {
  tags: string[];
  active_only: boolean;
  search?: string | null;
  os_type?: string | null;
  site?: string | null;
  environment?: string | null;
  criticality?: HostCriticality | null;
}

export interface InventoryScan {
  id: number;
  target: string;
  status: string;
  started_at?: string;
  finished_at?: string;
  error_message?: string;
  hosts_found: number;
  hosts_created: number;
  nmap_flags?: string | null;
  method?: string;
  snmp_port?: number | null;
  created_at: string;
}

export interface InventoryScanResult {
  id: number;
  ip_address: string;
  resolved_hostname?: string;
  host_id?: number;
  open_ports: number[];
  ports_scanned?: boolean;
  platform_hint?: string | null;
  is_active: boolean;
  created_at: string;
}

export interface InventoryScanDetail extends InventoryScan {
  results: InventoryScanResult[];
}

export type DirectoryMissingHostPolicy = "none" | "inactive" | "stale";

export interface DirectorySource {
  id: number;
  name: string;
  server: string;
  port: number;
  use_ssl: boolean;
  start_tls: boolean;
  verify_tls: boolean;
  base_dn: string;
  bind_dn: string;
  enabled_only: boolean;
  map_ou_to_site: boolean;
  import_limit?: number | null;
  computer_filter?: string | null;
  ou_field_map?: { site?: string; environment?: string; criticality?: string } | null;
  is_active: boolean;
  cron_expression?: string | null;
  is_scheduled: boolean;
  last_scheduled_at?: string | null;
  missing_host_policy: DirectoryMissingHostPolicy;
  has_bind_password: boolean;
  created_at: string;
}

export interface DirectorySourceInput {
  name: string;
  server: string;
  port: number;
  use_ssl: boolean;
  start_tls: boolean;
  verify_tls: boolean;
  base_dn: string;
  bind_dn: string;
  bind_password?: string;
  enabled_only: boolean;
  map_ou_to_site: boolean;
  import_limit?: number | null;
  computer_filter?: string | null;
  ou_field_map?: { site?: string; environment?: string; criticality?: string } | null;
  is_active: boolean;
  cron_expression?: string | null;
  is_scheduled: boolean;
  missing_host_policy: DirectoryMissingHostPolicy;
}

export type InventorySourceKind = "freeipa" | "aldpro" | "netbox" | "proxmox" | "vsphere";

export interface InventorySource {
  id: number;
  name: string;
  kind: InventorySourceKind;
  base_url: string;
  username?: string | null;
  verify_tls: boolean;
  is_active: boolean;
  cron_expression?: string | null;
  is_scheduled: boolean;
  last_scheduled_at?: string | null;
  has_secret: boolean;
  created_at: string;
}

export interface InventorySourceInput {
  name: string;
  kind: InventorySourceKind;
  base_url: string;
  username?: string | null;
  secret?: string;
  verify_tls: boolean;
  is_active: boolean;
  cron_expression?: string | null;
  is_scheduled: boolean;
}

export interface InventorySourceSync {
  id: number;
  source_id: number;
  status: string;
  hosts_found: number;
  hosts_created: number;
  hosts_updated: number;
  hosts_matched: number;
  error_message?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  created_at: string;
}

export interface DirectorySync {
  id: number;
  source_id: number;
  status: string;
  hosts_found: number;
  hosts_created: number;
  hosts_updated: number;
  hosts_matched: number;
  error_message?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  created_at: string;
}

export type WebhookEventKey = "run_completed" | "run_failed" | "run_stale" | "dispatch_failed";

export type OperationsScope = "standard" | "network";
export type NetworkCheckMode = "remote" | "config_upload" | "both";

export interface Job {
  id: number;
  name: string;
  profile_id?: number | null;
  profile_ids?: number[];
  profile_version_id?: number | null;
  playbook_id?: number | null;
  execution_type?: "ssh" | "winrm" | "ansible" | "python" | null;
  scope?: OperationsScope;
  network_check_mode?: NetworkCheckMode | null;
  host_ids: number[];
  dynamic_filter?: DynamicHostFilter | null;
  is_scheduled: boolean;
  is_active: boolean;
  cron_expression?: string;
  auto_enforce_enabled?: boolean;
  auto_enforce_rules?: string[] | null;
  owner_sub?: string | null;
  webhook_enabled?: boolean;
  webhook_events?: WebhookEventKey[];
  has_webhook_url?: boolean;
}

export interface JobTemplate {
  id: number;
  name: string;
  description?: string | null;
  profile_id?: number | null;
  playbook_id?: number | null;
  execution_type?: "ssh" | "winrm" | "ansible" | "python" | null;
  host_ids: number[];
  dynamic_filter?: DynamicHostFilter | null;
  is_scheduled: boolean;
  is_active: boolean;
  cron_expression?: string | null;
  profile_name?: string | null;
  playbook_name?: string | null;
  created_at: string;
  updated_at: string;
  owner_sub?: string | null;
}

export type JobRunSubset = "failed" | "skipped" | "selected" | "all";

export interface JobRun {
  id: number;
  job_id: number;
  status: string;
  started_at?: string;
  finished_at?: string;
  created_at?: string;
  error_message?: string;
  check_mode?: boolean;
  host_ids?: number[] | null;
  is_partial?: boolean;
  subset_kind?: "failed" | "skipped" | "selected" | "central" | "zone" | "collector" | null;
  zone?: string | null;
  source_run_id?: number | null;
  hosts_total?: number | null;
  hosts_done?: number | null;
  hosts_failed?: number | null;
  run_ids?: number[];
  pass_count?: number | null;
  fail_count?: number | null;
  skip_count?: number | null;
  error_count?: number | null;
  check_count?: number | null;
}

export interface JobRunHostState {
  host_id: number;
  host_name: string;
  status: "pending" | "done" | "failed" | string;
}

export interface InboxItem {
  id: number;
  event_type: string;
  job_name?: string | null;
  run_id?: number | null;
  waiver_id?: number | null;
  rule_name?: string | null;
  days_left?: number | null;
  href: string;
  created_at: string;
  read: boolean;
}

export interface InboxList {
  unread: number;
  items: InboxItem[];
}

export interface JobRunRerunTargets {
  source_run_id: number;
  is_partial: boolean;
  host_ids: number[];
  failed_host_ids: number[];
  skipped_host_ids: number[];
}

export interface CveRef {
  cve_id: string;
  summary?: string | null;
  matched_by: "rule" | "package" | "rule_and_package";
}

export interface CveFeedEntry {
  id: number;
  cve_id: string;
  requirement_id: string;
  profile_name: string;
  summary?: string | null;
}

export interface CveFeedEntryInput {
  cve_id: string;
  requirement_id: string;
  profile_name: string;
  summary?: string | null;
}

export interface CveFeedStatus {
  loaded: boolean;
  entry_count: number;
  imported_at?: string | null;
  entries?: CveFeedEntry[];
}

export interface CheckResult {
  id: number;
  host_id: number;
  host_name?: string | null;
  rule_tech_name: string;
  status: string;
  message?: string;
  raw_output?: string;
  is_waived?: boolean;
  waiver_id?: number | null;
  cve_refs?: CveRef[];
}

export type WaiverStatus = "pending" | "approved" | "rejected" | "expired" | "revoked";

export interface ComplianceWaiver {
  id: number;
  profile_id: number;
  rule_tech_name: string;
  rule_tech_names?: string[] | null;
  host_id?: number | null;
  job_id?: number | null;
  scope_site?: string | null;
  scope_environment?: string | null;
  scope_tag?: string | null;
  reason: string;
  change_ticket?: string | null;
  status: WaiverStatus;
  requested_by: string;
  approved_by?: string | null;
  approved_at?: string | null;
  rejected_by?: string | null;
  rejected_at?: string | null;
  rejection_reason?: string | null;
  expires_at?: string | null;
  is_active: boolean;
  owner_sub?: string | null;
  created_at: string;
  updated_at: string;
}

export interface WaiverHistoryEntry {
  id: number;
  created_at: string;
  actor_username: string;
  action: string;
  outcome: string;
  metadata_json?: Record<string, unknown> | null;
}

export interface WaiversBulkActionResult {
  succeeded: number[];
  failed: Array<{ waiver_id: number; message: string; code?: string | null }>;
}

export type PlaybookConnectionMode = "auto" | "ssh" | "paramiko" | "winrm";

export interface PlaybookTemplate {
  id: string;
  name: string;
  description: string;
  category: string;
  content: string;
  content_fast?: string | null;
}

export interface PlaybookRun {
  id: number;
  job_id: number;
  playbook_id?: number | null;
  playbook_name?: string | null;
  status: string;
  started_at?: string;
  finished_at?: string;
  error_message?: string;
  created_at: string;
  host_count: number;
  host_ids?: number[];
  check_mode?: boolean;
}

export interface JobRunDetail extends JobRun {
  check_results: CheckResult[];
}

export interface JobRunLogEntry {
  job_run_id: number;
  level: string;
  message: string;
  timestamp: string;
}

export interface AuditFlowLogEntry {
  audit_flow_run_id: number;
  level: string;
  message: string;
  timestamp: string;
}

export interface ReportSummary {
  job_run_id: number;
  total_checks: number;
  passed: number;
  failed: number;
  skipped: number;
  errors: number;
  waived?: number;
  compliance_percent: number;
  compliance_percent_raw?: number | null;
  ingress?: string | null;
  script_hashes?: Record<string, string>;
}

export type DriftChange = "improved" | "regressed" | "unchanged" | "new" | "removed";

export interface DriftItem {
  host_id: number;
  rule_tech_name: string;
  baseline_status: string | null;
  current_status: string | null;
  baseline_message?: string | null;
  current_message?: string | null;
  change: DriftChange;
}

export interface DriftSummary {
  current_run_id: number;
  baseline_run_id: number;
  improved: number;
  regressed: number;
  unchanged: number;
  new: number;
  removed: number;
  baseline_compliance_percent: number;
  current_compliance_percent: number;
  compliance_delta: number;
  baseline_failed?: number;
  closed_failed?: number;
  closed_fail_percent?: number | null;
}

export interface DriftReport {
  summary: DriftSummary;
  items: DriftItem[];
}

export interface DiffRow {
  key: string;
  host_id: number;
  rule_tech_name: string;
  left_status: string | null;
  right_status: string | null;
  left_message: string | null;
  right_message: string | null;
  change: DriftChange;
}

export interface DiffSummary {
  left_run_id: number;
  right_run_id: number;
  improved: number;
  regressed: number;
  unchanged: number;
  new: number;
  removed: number;
  left_compliance_percent: number;
  right_compliance_percent: number;
  compliance_delta: number;
  baseline_failed?: number;
  closed_failed?: number;
  closed_fail_percent?: number | null;
}

export interface DiffReport {
  summary: DiffSummary;
  items: DiffRow[];
}

export interface MultiRunCompareRunSummary {
  run_id: number;
  job_id: number;
  status: string;
  finished_at: string | null;
  compliance_percent: number;
  total_checks: number;
  passed: number;
  failed: number;
  skipped: number;
  errors: number;
}

export interface MultiRunCompareCell {
  run_id: number;
  status: string | null;
  message: string | null;
}

export interface MultiRunCompareRow {
  host_id: number;
  rule_tech_name: string;
  severity: string | null;
  cells: MultiRunCompareCell[];
}

export interface MultiRunCompareReport {
  job_id: number;
  run_ids: number[];
  runs: MultiRunCompareRunSummary[];
  rows: MultiRunCompareRow[];
}

export interface JobBaseline {
  baseline_run_id: number | null;
}

export interface ComplianceTimelinePoint {
  run_id: number;
  job_id: number;
  job_name: string;
  finished_at: string;
  compliance_percent: number;
  passed: number;
  failed: number;
  total_checks: number;
}

export interface HostCompliancePoint {
  host_id: number;
  host_name: string;
  compliance_percent: number;
  passed: number;
  failed: number;
  total_checks: number;
}

export interface ProfileCompliancePoint {
  profile_id: number;
  profile_name: string;
  job_count: number;
  avg_compliance_percent: number;
  latest_run_id: number | null;
}

export interface StatusCountPoint {
  key: string;
  count: number;
}

export interface DailyOpsPoint {
  day: string;
  runs: number;
  passed: number;
  failed: number;
  avg_compliance_percent: number;
}

export interface PlatformOpsPoint {
  platform: string;
  hosts: number;
  checks: number;
  avg_compliance_percent: number;
}

export interface RuleFailPoint {
  rule_tech_name: string;
  fail_count: number;
}

export interface ComplianceBandPoint {
  band: string;
  count: number;
}

export interface WeekdayHeatCell {
  weekday: number;
  week_index: number;
  week_start?: string | null;
  day?: string | null;
  avg_compliance_percent: number | null;
  runs: number;
}

export interface JobOpsPoint {
  job_id: number;
  job_name: string;
  runs: number;
  avg_compliance_percent: number;
  passed: number;
  failed: number;
  latest_run_id?: number | null;
}

export interface ComplianceOpsKpis {
  avg_compliance_percent: number | null;
  prev_avg_compliance_percent: number | null;
  completed_runs: number;
  failed_runs: number;
  running_runs: number;
  total_checks: number;
  passed: number;
  failed: number;
  skipped: number;
  errors: number;
  hosts: number;
  profiles: number;
  jobs?: number;
  waivers_approved: number;
  waivers_pending: number;
}

export interface ComplianceOpsOverview {
  days: number;
  kpis: ComplianceOpsKpis;
  outcome_mix: StatusCountPoint[];
  run_status_mix: StatusCountPoint[];
  bands: ComplianceBandPoint[];
  daily: DailyOpsPoint[];
  by_platform: PlatformOpsPoint[];
  by_job?: JobOpsPoint[];
  top_failing_rules: RuleFailPoint[];
  heatmap: WeekdayHeatCell[];
}

export interface RemediationJob {
  id: number;
  name: string;
  profile_id: number;
  profile_ids?: number[];
  remediation_script_id?: number | null;
  execution_type: "ssh" | "winrm" | "python" | "ansible";
  scope?: OperationsScope;
  // True = dry run: the job reports what it would fix and changes nothing on the host.
  check_mode: boolean;
  dynamic_filter?: DynamicHostFilter | null;
  cron_expression?: string | null;
  is_scheduled: boolean;
  is_active: boolean;
  created_at: string;
  host_ids: number[];
  owner_sub?: string | null;
  webhook_enabled?: boolean;
  webhook_events?: WebhookEventKey[];
  has_webhook_url?: boolean;
  canary_enabled?: boolean;
  canary_environment?: string | null;
  canary_percent?: number;
  canary_stop_percent?: number;
}

export interface RemediationApproval {
  id: number;
  kind: "run" | "rollback";
  status: "pending" | "approved" | "rejected";
  host_id?: number | null;
  requested_by: string;
  requested_at: string;
  change_ticket?: string | null;
  decided_by?: string | null;
  decided_at?: string | null;
}

export interface RemediationImpact {
  hosts: number;
  safe: number;
  service_restart: number;
  reboot_required: number;
  unknown: number;
  requires_approval: boolean;
}

export interface RemediationRun {
  id: number;
  remediation_job_id: number;
  status: string;
  started_at?: string;
  finished_at?: string;
  error_message?: string;
  change_ticket?: string | null;
  backup_status?: string;
  created_at: string;
  host_ids?: number[] | null;
  wave_index?: number | null;
  wave_count?: number | null;
  canary_stopped?: boolean;
  error_host_count?: number | null;
  canary_next_started?: boolean;
  approval?: RemediationApproval | null;
}

export interface RemediationResult {
  id: number;
  remediation_run_id: number;
  host_id: number;
  script_name: string;
  rule_tech_name?: string;
  status: string;
  message?: string;
  raw_output?: string;
  created_at: string;
}

export interface RemediationBackupArtifact {
  id: number;
  remediation_run_id: number;
  host_id: number;
  platform: string;
  kind: string;
  path_or_key: string;
  sha256: string;
  byte_size: number;
  created_at: string;
}

export interface RemediationRunDetail extends RemediationRun {
  results: RemediationResult[];
  backup_artifacts?: RemediationBackupArtifact[];
  rollback_results_json?: { items?: Array<{ host_id: number; path?: string; status: string; message?: string }> } | null;
}

export interface MaintenanceWindow {
  id: number;
  site?: string | null;
  environment?: string | null;
  days_of_week: string;
  start_time: string;
  end_time: string;
  tz: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export type FindingCampaignStatus = "open" | "in_progress" | "closed";

export interface CollectorImportResult {
  run_id: number;
  job_id: number;
  host_id: number;
  host_created: boolean;
  results_count: number;
  status: string;
  ingress?: string | null;
}

export interface FindingCampaignProgress {
  hosts_total: number;
  fail: number;
  pass_count: number;
  waived: number;
}

export interface FindingCampaign {
  id: number;
  profile_id: number;
  profile_name?: string | null;
  rule_tech_name: string;
  scope_site?: string | null;
  scope_environment?: string | null;
  scope_tags: string[];
  status: FindingCampaignStatus;
  owner_sub?: string | null;
  created_at: string;
  updated_at: string;
  progress: FindingCampaignProgress;
}

export interface FindingCampaignRemediateResult {
  remediation_job_id: number;
  remediation_run_id: number | null;
  approval_pending: boolean;
}


export interface AuditLog {
  id: number;
  created_at: string;
  actor_username: string;
  actor_roles?: string[] | null;
  action: string;
  resource_type: string;
  resource_id?: string | null;
  resource_name?: string | null;
  outcome: "success" | "failed" | "skipped";
  ip_address?: string | null;
  user_agent?: string | null;
  metadata_json?: Record<string, unknown> | null;
}

export interface SystemHealthComponent {
  status: "ok" | "error";
  detail?: string | null;
}

export interface SystemHealth {
  status: "ok" | "error";
  components: Record<string, SystemHealthComponent>;
  queues: Record<string, number>;
  retention_days: number;
  // False = one administrator may run remediation alone and approve their own request.
  remediation_approval_required: boolean;
}

export interface AuditMetricPoint {
  label: string;
  count: number;
}

export interface AuditTimelinePoint {
  day: string;
  count: number;
}

export interface AuditOverview {
  total_events: number;
  period_days: number;
  events_over_time: AuditTimelinePoint[];
  top_actions: AuditMetricPoint[];
  top_actors: AuditMetricPoint[];
  outcomes: AuditMetricPoint[];
  resource_types: AuditMetricPoint[];
}

export type SearchResultType = "host" | "job" | "run" | "profile" | "remediation";

export interface SearchResultItem {
  type: SearchResultType;
  id: number;
  title: string;
  subtitle?: string | null;
  href: string;
  score?: number | null;
}

export interface SearchResponse {
  items: SearchResultItem[];
  query: string;
}

export type AuditMapService = {
  id: number | null;
  port: number;
  protocol: string;
  source: "connection" | "scan" | "manual" | string;
  confirmed: boolean;
  status: "pass" | "fail" | "error" | "unchecked" | string;
  coverage_reason: "unchecked" | "no_profile" | null;
};

export type AuditMapViewName = "network" | "service" | "platform" | "profile";

export type AuditMapNode = {
  host_id: number;
  name: string;
  hostname: string;
  ip: string | null;
  dns: string | null;
  port: number;
  os_type: string | null;
  site: string | null;
  environment: string | null;
  criticality: string | null;
  tags: string[];
  status: "pass" | "fail" | "error" | "unchecked";
  last_job_run_id: number | null;
  profile_id: number | null;
  profile_name: string | null;
  checks: { pass: number; fail: number; error: number } | null;
  x: number | null;
  y: number | null;
  subnet: string | null;
  services: AuditMapService[];
};

export type AuditMapPayload = {
  site: string | null;
  sites: string[];
  has_unassigned: boolean;
  truncated: boolean;
  groups: { subnet: string | null; nodes: AuditMapNode[] }[];
  views: Record<AuditMapViewName, { key: string | null; status: AuditMapNode["status"]; nodes: AuditMapNode[] }[]>;
  layouts: Partial<Record<AuditMapViewName, { host_id: number; x: number; y: number }[]>>;
  edges: {
    id: number;
    source_host_id: number;
    source_port: number;
    target_host_id: number;
    target_port: number;
  }[];
  profiles: { id: number; name: string }[];
};

export type AagProvider = "none" | "internal" | "external";

export interface AagStatus {
  enabled: boolean;
  provider: AagProvider;
  model_name?: string | null;
  reachable?: boolean | null;
  demo_mode: boolean;
}

export interface AagUsageModel {
  model_name: string;
  other: boolean;
  calls: number;
  failed: number;
  tokens: number;
  explain_calls: number;
  generate_calls: number;
}

export interface AagUsage {
  explain_total: number;
  explain_completed: number;
  explain_failed: number;
  explain_pending: number;
  generate_total: number;
  generate_completed: number;
  generate_failed: number;
  generate_pending: number;
  profiles_in_list: number;
  profiles_ready: number;
  calls_total: number;
  calls_failed: number;
  providers: number;
  explain_runs: number;
  tokens_total: number;
  tokens_explain: number;
  tokens_generate: number;
  duration_ms_avg: number;
  models: AagUsageModel[];
}

export interface AagConnection {
  id?: number | null;
  provider: AagProvider;
  internal_base_url?: string | null;
  external_base_url?: string | null;
  model_name?: string | null;
  has_external_key: boolean;
  enabled: boolean;
  selected?: boolean;
  timeout_seconds: number;
  max_tokens: number;
  updated_by?: string | null;
  updated_at?: string | null;
}

export interface AagConnectionInput {
  id?: number | null;
  provider: AagProvider;
  enabled?: boolean;
  internal_base_url?: string | null;
  external_base_url?: string | null;
  model_name?: string | null;
  external_api_key?: string | null;
  timeout_seconds?: number;
  max_tokens?: number;
}

export interface AagConnectionTestResult {
  ok: boolean;
  provider: AagProvider;
  host?: string | null;
  model_name?: string | null;
  message: string;
}

export interface AagCallLogEntry {
  id: number;
  provider: string;
  target_host?: string | null;
  model_name?: string | null;
  input_hash: string;
  kind?: string | null;
  draft_type?: string | null;
  outcome?: string | null;
  error_code?: string | null;
  duration_ms?: number | null;
  run_id?: number | null;
  in_perimeter?: boolean;
  token_count?: number | null;
  created_by?: string | null;
  created_at: string;
}

export type AagTaskKind = "explain" | "generate" | "remediation";

export interface AagTaskInput {
  kind: AagTaskKind;
  prompt?: string | null;
  run_id?: number | null;
  compare_run_id?: number | null;
  rule_tech_name?: string | null;
  host_id?: number | null;
  check_ids?: number[];
  profile_name?: string | null;
  profile_version?: string | null;
  target_kind?: "os" | "software";
  target_name?: string | null;
  target_vendor?: string | null;
  target_version?: string | null;
  overview?: string | null;
  purpose?: string | null;
  script_kind?: "sh" | "ps1" | "py";
}

export interface AagExplainCandidate {
  id: number;
  rule_tech_name: string;
  host_id: number;
  host_name?: string | null;
  os_type?: string | null;
  message?: string | null;
  rule_text?: string | null;
  rule_title?: string | null;
  has_remediation: boolean;
  status: string;
}

export interface AagParagraph {
  text: string;
  confirmed: boolean;
  is_fact: boolean;
}

export interface AagExplainSection {
  rule: string;
  host: string;
  status: string;
  what: string;
  checked: string;
  did: string;
  confirmed: boolean;
}

export interface AagPackageDraft {
  description: Record<string, unknown>;
  rules: Record<string, unknown>;
  script_name: string;
  script: string;
}

export interface AagArtifact {
  id: number;
  kind: AagTaskKind;
  status: "pending" | "completed" | "failed" | string;
  provider: string;
  model_name?: string | null;
  target_host?: string | null;
  in_perimeter: boolean;
  input_hash: string;
  prompt_redacted: string;
  response_text?: string | null;
  citations_json?: { run_id?: number; rule_tech_name?: string; host_id?: number } | null;
  meta_json?: {
    files?: AagPackageDraft | null;
    validation_errors?: string[];
    imported_profile_name?: string;
    profile_name?: string;
    stream_chars?: number;
    checks?: { rule: string; host?: string; status: string; title?: string }[];
    remediation?: { profile_id?: number; script_name?: string; rule?: string } | null;
    draft?: {
      mode?: string;
      script_name?: string;
      diff?: string;
      task?: string;
      result_script?: string;
      comment?: string;
    } | null;
    accepted_by?: string;
    accepted_version_number?: number;
    accepted_script_file?: string;
  } | null;
  paragraphs?: AagParagraph[];
  explain_sections?: AagExplainSection[];
  host_filter?: {
    site?: string;
    environment?: string;
    tag?: string;
    os_type?: string;
    criticality?: string;
    active_only?: boolean;
  } | null;
  error_message?: string | null;
  requested_by?: string | null;
  created_at: string;
  finished_at?: string | null;
}

