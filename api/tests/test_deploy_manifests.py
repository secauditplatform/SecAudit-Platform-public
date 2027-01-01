"""Production compose and Helm chart keep the required SecAudit services."""

from pathlib import Path

import pytest
import yaml


def _repo_root() -> Path:
    here = Path(__file__).resolve()
    for candidate in (here.parents[2], here.parents[1], Path("/repo")):
        if (candidate / "deploy" / "compose" / "docker-compose.prod.yml").is_file():
            return candidate
    return here.parents[2]


ROOT = _repo_root()
pytestmark = pytest.mark.skipif(
    not (ROOT / "deploy" / "compose" / "docker-compose.prod.yml").is_file(),
    reason="deploy manifests are not mounted in the API test container",
)


def test_prod_compose_declares_core_services_and_required_secrets():
    path = ROOT / "deploy" / "compose" / "docker-compose.prod.yml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    services = data["services"]
    for name in ("postgres", "redis", "api", "worker", "beat", "frontend"):
        assert name in services
    text = path.read_text(encoding="utf-8")
    assert "SECRET_KEY:?" in text
    assert "POSTGRES_PASSWORD:?" in text
    assert "REDIS_PASSWORD:?" in text


def test_helm_chart_names_api_worker_frontend():
    chart = yaml.safe_load((ROOT / "deploy" / "helm" / "secaudit" / "Chart.yaml").read_text(encoding="utf-8"))
    assert chart["name"] == "secaudit"
    templates = ROOT / "deploy" / "helm" / "secaudit" / "templates"
    names = {path.name for path in templates.glob("*.yaml")}
    assert "api-deployment.yaml" in names
    assert "worker-deployment.yaml" in names
    assert "frontend-deployment.yaml" in names
    assert "backup-cronjob.yaml" in names
