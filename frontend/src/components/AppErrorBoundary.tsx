import { Component, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "../i18n/I18nProvider";
import { Button } from "./ui/Button";
import { Panel } from "./ui/Panel";

type BoundaryState = { error: Error | null };

export class AppErrorBoundary extends Component<{ children: ReactNode }, BoundaryState> {
  state: BoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): BoundaryState {
    return { error };
  }

  render() {
    if (this.state.error) {
      return <ErrorFallback onReload={() => window.location.reload()} />;
    }
    return this.props.children;
  }
}

function ErrorFallback({ onReload }: { onReload: () => void }) {
  const { t } = useTranslation();
  return (
    <div className="pf-page" style={{ padding: "2rem" }}>
      <Panel title={t("routeErrors.boundaryTitle")}>
        <p>{t("routeErrors.boundaryBody")}</p>
        <Button type="button" onClick={onReload}>
          {t("routeErrors.reload")}
        </Button>
      </Panel>
    </div>
  );
}

export function NotFoundPage() {
  const { t } = useTranslation();
  return (
    <Panel title={t("routeErrors.notFoundTitle")}>
      <p>{t("routeErrors.notFoundBody")}</p>
      <Link to="/">{t("routeErrors.notFoundHome")}</Link>
    </Panel>
  );
}
