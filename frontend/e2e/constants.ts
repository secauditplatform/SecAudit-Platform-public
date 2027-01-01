export const E2E_ADMIN = {
  username: process.env.E2E_ADMIN_USERNAME ?? "e2e-admin",
  password: process.env.E2E_ADMIN_PASSWORD ?? "e2e-admin-password-32chars-min",
} as const;

export const E2E_APPROVER = {
  username: process.env.E2E_APPROVER_USERNAME ?? "e2e-approver",
  password: process.env.E2E_APPROVER_PASSWORD ?? "e2e-approver-password-32chars",
} as const;

export const E2E_OPERATOR = {
  username: process.env.E2E_OPERATOR_USERNAME ?? "e2e-operator",
  password: process.env.E2E_OPERATOR_PASSWORD ?? "e2e-operator-password-32chars",
} as const;

export const E2E_AUDITOR = {
  username: process.env.E2E_AUDITOR_USERNAME ?? "e2e-auditor",
  password: process.env.E2E_AUDITOR_PASSWORD ?? "e2e-auditor-password-32chars",
} as const;

export const E2E_DATA = {
  profileName: "E2E Test Profile",
  networkProfileName: "E2E Network Profile",
  hostName: "e2e-host",
  networkHostName: "e2e-network-host",
  jobName: "E2E Compliance Job",
  networkJobName: "E2E Network Upload Job",
  playbookName: "E2E Playbook",
  remediationJobName: "E2E Remediation Job",
  remediationTicket: "CHG-E2E-UI",
  failRule: "e2e.check.fail",
  passRule: "e2e.check.pass",
  auditFlowTemplateName: "E2E AuditFlow Template",
  networkConfigFilename: "e2e-cisco-running.cfg",
  waiverReason: "E2E waiver justification for FAIL check",
} as const;

export const LOCALE_STORAGE_KEY = "secaudit_locale";
