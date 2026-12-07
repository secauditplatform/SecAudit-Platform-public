import type { RemediationImpact } from "../api/client";
import { useTranslation } from "../i18n/I18nProvider";
import { remediationImpactModel, type ImpactScope } from "../utils/remediationImpact";
import { IconCheck } from "./ui/Icons";
import { StatTile } from "./ui/StatTile";

/** Scope of a remediation launch as big figures, then only the effects it may have on a host. */
export function RemediationImpactSummary({
  scope,
  impact,
}: {
  scope: ImpactScope;
  /** Left out for a dry run: it changes nothing on the hosts. */
  impact?: Pick<RemediationImpact, "service_restart" | "reboot_required" | "unknown">;
}) {
  const { t } = useTranslation();
  const model = remediationImpactModel(t, scope, impact);

  return (
    <div className="pf-impact">
      <div className="pf-impact__stats">
        {model.stats.map((stat) => (
          <StatTile key={stat.label} label={stat.label} value={stat.value} variant={stat.variant} />
        ))}
      </div>
      {model.effects.length ? (
        <ul className="pf-impact__effects">
          {model.effects.map((effect) => (
            <li key={effect.label} className={`pf-impact__effect pf-impact__effect--${effect.tone}`}>
              <span className="pf-impact__copy">
                <span className="pf-impact__title">{effect.label}</span>
                {effect.hint ? <span className="pf-impact__hint">{effect.hint}</span> : null}
              </span>
              <span className="pf-impact__count">{effect.value}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {model.calm.length ? (
        <ul className="pf-impact__calm">
          {model.calm.map((line) => (
            <li key={line}>
              <IconCheck className="pf-impact__calm-icon" />
              {line}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
