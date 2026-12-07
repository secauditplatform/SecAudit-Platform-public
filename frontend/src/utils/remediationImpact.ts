import type { RemediationImpact } from "../api/client";

type Translate = (key: string, params?: Record<string, string | number>) => string;

export type ImpactScope = { hosts: number; rules?: number; failed?: number };

export type RemediationImpactModel = {
  stats: { label: string; value: number; variant: "default" | "info" | "danger" }[];
  /** What the run may do to a host. Unassessed rules are flagged, never called safe. */
  effects: { label: string; value: number; hint?: string; tone: "warning" | "danger" }[];
  /** What is not expected, said plainly. */
  calm: string[];
};

/** What a launch covers and what it may do to the hosts; no impact for a dry run. */
export function remediationImpactModel(
  t: Translate,
  scope: ImpactScope,
  impact?: Pick<RemediationImpact, "service_restart" | "reboot_required" | "unknown">,
): RemediationImpactModel {
  const stats = [
    ...(scope.rules === undefined
      ? []
      : [{ label: t("remediation.impactRules"), value: scope.rules, variant: "default" as const }]),
    { label: t("remediation.impactHosts"), value: scope.hosts, variant: "info" as const },
    ...(scope.failed === undefined
      ? []
      : [{ label: t("remediation.impactFailed"), value: scope.failed, variant: "danger" as const }]),
  ];
  if (!impact) return { stats, effects: [], calm: [] };
  return {
    stats,
    effects: [
      ...(impact.unknown > 0
        ? [
            {
              label: t("remediation.impactUnknown"),
              value: impact.unknown,
              hint: t("remediation.impactUnknownHint"),
              tone: "warning" as const,
            },
          ]
        : []),
      ...(impact.service_restart > 0
        ? [{ label: t("remediation.impactRestart"), value: impact.service_restart, tone: "warning" as const }]
        : []),
      ...(impact.reboot_required > 0
        ? [{ label: t("remediation.impactReboot"), value: impact.reboot_required, tone: "danger" as const }]
        : []),
    ],
    // An unassessed rule may restart something, so nothing is promised to be calm.
    calm:
      impact.unknown > 0
        ? []
        : [
            ...(impact.service_restart === 0 ? [t("remediation.impactNoRestarts")] : []),
            ...(impact.reboot_required === 0 ? [t("remediation.impactNoReboots")] : []),
          ],
  };
}
