# SecAudit Platform

<p align="center">
  <strong>On-prem compliance audit and remediation for Linux, Windows, and network devices</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg" alt="License"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-policy-green.svg" alt="Security policy"></a>
  <a href="docs/en/getting-started.md"><img src="https://img.shields.io/badge/docs-getting%20started-informational.svg" alt="Getting started"></a>
</p>

**SecAudit Platform** is an on-premises product for infrastructure compliance: import check packages, discover hosts, run audits, report findings, remediate, and re-check — in one cycle.

It is built for security and infrastructure teams that need a controlled, auditable workflow instead of ad-hoc scripts. Targets are reached over SSH, WinRM, Ansible, Python, OpenSCAP, and Netmiko.

# Main features

- **Full compliance lifecycle** — discover assets, run checks, report findings, remediate, and verify again in one controlled workflow.
- **One control plane, many targets** — audit Linux, Windows, and network devices over SSH, WinRM, Ansible, OpenSCAP, and Netmiko.
- **Portable profile packages** — ship custom rule packs or import SCAP / XCCDF / OVAL content into a versioned catalog.
- **Guided discovery with AuditFlow** — map the network, fingerprint OS, match profiles, and launch only the checks you select.
- **Actionable remediation** — apply packaged fix scripts on hosts, or export network CLI / config for operator-driven change.
- **Evidence-ready reporting** — HTML, PDF, and CSV plus drift, diff, compare, waivers, and trend views for audits and reviews.
- **Automation with playbooks** — run Ansible playbooks across Linux, Windows, and network scopes from the same jobs model.
- **Security built in** — Keycloak OIDC or local users, object-level RBAC, encrypted credentials, audit trail, and SIEM export.
- **Production-ready packaging** — develop on lab Compose; deploy with hardened Compose or Helm on your infrastructure.

## What's new in v2.3.0

v2.3.0 fills inventory from the systems that already list the hosts, and stores a collector or relay result only after that agent signed it.

- **Hosts can be imported from FreeIPA, ALD Pro, NetBox, Proxmox, and vSphere** — Hosts has Inventory connectors. A test connection shows a sample of names. Import creates and updates hosts. A powered-off VM stays in the list, and a scheduled run skips it. The connector reads the remote system.
- **A Windows or network check uses the protocol named on the host** — a WinRM credential names NTLM, Kerberos, or CredSSP. A Windows host that has an SSH credential and no WinRM credential runs the PowerShell check over SSH. A network host names CLI, NETCONF, RESTCONF, or REST.
- **AAG can draft a fix for a failed check** — the operator picks FAIL rows from a finished run. The draft is a unified diff against the current remediation script. Accept saves a new script variant and a profile version. The current script stays as it is, and the host is left for a later remediation run.
- **Every saved script keeps its history** — a save, upload, import, or accepted AI fix stores the text and its hash. History shows the diff and can put an older text back in the editor. A profile version records the script hashes it was built from.
- **An offline bundle belongs to the collector that was downloaded** — the download enrolls that collector for 30 days. The first import pins the key the collector generated. A later import must match that key. A bundle older than 48 hours, or one already imported, is refused. A hostname missing from inventory is created only after the operator confirms.
- **Each execution zone has its own relay agent** — an administrator enrolls the agent and is shown its token and signing key once. Every pull and every result is signed with that key. Host secrets on the pull are wrapped for that agent. Placing a Linux or UNIX host in a zone pins its SSH key when the host has none stored.
- **Local sign-in, waivers, and stored secrets follow a stricter default** — ten failed local logins lock that username for five minutes. Refresh issues a new token id and rejects a reused refresh token. A role named in the MFA policy, other than administrator, must enroll an authenticator before using the rest of the platform. Each API key is rate-limited. A requester cannot approve their own waiver, including an administrator, until single-administrator mode is turned on. Production Fernet encryption uses `SECRETS_KEY`. `scripts/rotate_secrets_key.py` rewrites stored secrets onto a new key. After remediation, re-audit is on by default. A compliance start that repeats the same `Idempotency-Key` returns the run already created.

## What's new in v2.2.0

v2.2.0 runs a check on a host the platform cannot reach, and lets a remediation move out one wave at a time.

- **An air-gapped host gets a signed collector** — the Offline tab downloads an archive with that profile's compliance scripts and a launcher (`run.sh` on Linux and UNIX, `run.ps1` on Windows). The launcher checks the scripts, runs them, and writes a results archive. Import verifies the Ed25519 signature before the results are stored. The imported job stays on that tab: its profile and job open in place, and a run can be opened, restarted, stopped, or deleted.
- **A zoned host is executed inside its segment** — a zone label sends the run to a relay worker there. The relay opens an outbound HTTPS connection, pulls one pending run, and pushes the results back with the same SSH, WinRM, OpenSCAP, and Ansible executors. A host with no zone stays on the central worker.
- **Remediation can start as a canary** — the first wave is one host, or every host in one environment, then a share of the rest. The next wave stays closed when the error share is above the stop line. The run shows which wave is live.
- **A scheduled audit can enforce the safe rules it was given** — auto-enforce stays off until an operator turns it on and picks the rules. After a full scheduled run, a FAIL of a selected rule becomes a targeted remediation inside the maintenance window, and a re-audit follows. A prod host files an approval. The event is written to the audit log and, when a SIEM channel is subscribed, to SIEM.
- **One finding is one campaign** — the card names the rule, the scope, and the owner, and takes its progress from the latest check results. From the card, that finding starts as a canary remediation.
- **A job can name several profiles, and the bell keeps the runs** — each selected profile starts its own run, for a compliance job and for a remediation. The bell records a completed run, a failed run, and a waiver that is about to expire. A host name opens that host's runs and one rule over time.

## What's new in v2.1.0

v2.1.0 keeps a selected remediation inside the rules it was given, and gives the stand one encrypted backup for Windows and Linux.

- **A selected-rule remediation cannot apply every rule** — the launch is refused when the script has no per-rule gate. Ansible still limits the run with tags. The launch dialog shows the host count, service restarts, and reboots before confirm.
- **Platform backup is the same command on both OSes** — `backup.ps1` and `backup.sh` write one AES-256-GCM archive. The passphrase comes only from `SECAUDIT_BACKUP_PASSPHRASE`. PostgreSQL can be restored to a point in time from the base backup and WAL. The evidence private key stays inside the archive; the public key is copied to `backups/escrow/`.
- **A rule names the files it changes** — `backup_paths` is the snapshot list (absolute paths and registry keys). Free-text `scope` is not turned into paths.
- **A scan that already started is not started again** — AuditFlow moves a run to scanning only from pending, so a redelivered task does not repeat the sweep. Directory sync keeps the real error and retries a transient failure. A new directory source verifies TLS when StartTLS is on. Auto-execute opens one compliance job per profile. A later template run can notify on a new host or a new port.
- **Runs stay inside the scope they were given** — a one-shot Python check does not keep a long-lived interpreter, and an SSH retry is only for an authentication failure. A waiver can name several rules, and a scheduled report can be limited to a site, environment, or profile. Notification delivery is recorded, and host lists page past 200.

## What's new in v2.0.0

v2.0.0 lets an operator tune a check, run only the rules that matter, and put a host back after remediation.

- **Typed check parameters** — `variables.json` is an optional package file: name, type, default, and the rules it binds. A profile version stores the chosen values, and the audit reads them as `SECAUDIT_VAR_*`.
- **A run can execute a subset of rules** — audit and remediation take a rule allowlist across shell, Ansible, and SCAP. The Review step uses the same Audit and Re-audit badges as the rest of the run.
- **Remediation has a way back** — Linux, Services, and UNIX Platform ship `*_remediation_restore.sh` beside the remediation script. Restore replays the on-host journal and `*.secaudit.bak`. The platform also accepts a backup/restore script pair, a maintenance window, and a production change ticket. Package upgrades, bootloader arguments, and a few service-side changes stay as they are.
- **Matching and login follow the machine** — profile fit uses the distro and OS version. AuditFlow no longer treats a loose distro string as a match, and a check starts only from Run. An SSH login can run the check as itself, without sudo. Directory import can be limited and scheduled.
- **A thin target still produces a result** — failed remediation rows name the host. JSONL check output is parsed, and OVAL is evaluated on the worker when `oscap` is missing on the host. Deleting a profile asks which playbooks, jobs, and reports to remove with it. A waiver can be scoped to a site, environment, or tag, and a Security Approver can be limited to those.

## What's new in v1.9.0

- **Remediation from failed rules** — pick which failed rules to remediate from a finished run, dry-run with Ansible `--check --diff`, and optionally re-audit when remediation finishes.
- **Host-subset reruns and preflight** — re-run a job on selected hosts only; probe SSH/WinRM access and profile applicability before a full run.
- **Large fleets stay responsive** — paginated hosts, leaner check payloads, and Celery limits that scale with host count.

## What's new in v1.8.0

- **Profile versions and script variants** — named check sets with one active version, optional job pinning, and a version snapshot in every run; add or remove audit and remediation scripts without re-importing, and see which jobs, runs, and results a version deletion removes.
- **UNIX hosts** — FreeBSD, OpenBSD, NetBSD, Solaris/illumos, AIX, HP-UX, and macOS get a platform tab, host filter, SSH fingerprint, playbook scope, and inventory playbook.
- **Service credentials only where needed** — a profile asks for a service login only when its audit script reads one; remote commands get EOF on stdin, so a waiting tool cannot hold a run until timeout.

## What's new in v1.7.0

v1.7.0 adds AAG, an assistant that sits beside the audit. It can explain a finished check or draft a custom profile. It does not write results, start a job, or start remediation.

- **An explanation stays tied to the run** — the operator chooses FAIL or ERROR rows. Each sentence cites that run and that rule, and a sentence without a citation is marked. A finished answer is kept and shown again. A failed one can be asked again.
- **A prompt can become a profile** — the draft passes the same validator as an import, then joins the profile list as `custom`. An existing name is left untouched, and nothing is scheduled to run. A name that presents the package as an official baseline is refused.
- **One provider, chosen by an administrator** — an internal model or an external HTTPS API. The key is stored encrypted and is never shown back. Until that provider is turned on, every saved provider stays offline. A call can wait up to 120 minutes.

## What's new in v1.6.0

- **One IPv6 address is a scan target** — a single IPv6 address, or a hostname that resolves to AAAA, reaches nmap, SSH/WinRM, and the report as an address. An IPv6 prefix is rejected in the UI.
- **AuditFlow templates follow the inventory** — a template stores a tag and site rule. Each run uses the hosts that match now, and a host already covered by a written CIDR or the same SSH fingerprint is not added twice.
- **Customer CVE notes beside FAIL** — a customer CVE feed can sit next to a failed check. The check status does not change, and SecAudit does not scan package versions or keep its own CVE database.
- **Console token stays out of the URL** — the sandbox console sends the JWT in the `Authorization` header.

## What's new in v1.5.0

- **Audit Map** — one inventory view of checked hosts and services, as a map, a list, or a diagram, cut by network, ports, platform, and profile. Node color is the latest check result.
- **Hosts grouped by profile** — the map groups hosts by the profile of the latest check, and the host card names that profile.
- **Bulk host classification** — set site, environment, and criticality on the selected hosts. An empty field does not wipe a value already stored.
- **Failed inventory scans stay visible** — a failed nmap or SNMP scan is a Celery task error, with retry and the dead-letter queue.

## What's new in v1.4.0

- **SNMP inventory discovery** — SNMPv2c community and SNMPv3 use the same targets and the same host list as nmap. The AuditFlow wizard stays nmap-only.
- **Local MFA and API keys** — TOTP on local login, and scoped service-account API keys for automation.
- **Richer discovery** — AD/LDAP computer sync, SNMP probes, AuditFlow templates, and profile match hints.
- **Inventory context** — site, environment, and criticality on hosts, plus CSV import.
- **Safer change** — waiver change tickets, and Ansible check mode before a live playbook run.
- **Telegram notifications** — a delivery channel next to webhook and email.
- **Run evidence** — each job run keeps a snapshot of the profile that actually executed.

## What's new in v1.3.0

- **CSV host import** — import hosts from a CSV file after a preview of what will be written.
- **Evidence pack** — the run ZIP carries a signed pack: profile snapshot, waivers, sha256 hashes, and `manifest.sha256`.
- **Secrets stay out of AuditFlow live logs** — credentials are redacted in the live log stream.
- **Hard WinRM cancel** — cancelling a run stops the remote PowerShell process.
- **Every shipped locale is filled** — UI strings are translated in all twelve locales.

## What's new in v1.2.0

- **Directory inventory** — import computer objects from AD and LDAP into the same inventory as nmap.
- **Telegram notifications** — Telegram is a notification channel.
- **Scoped API keys** — service-account keys (`sa_*`) for CI/CD, limited by scope.
- **Playbook check mode** — Ansible `--check --diff` on playbook runs.
- **AuditFlow drift** — see which hosts appeared or disappeared between scans, with match-confidence hints and a closed-FAIL view.

## What's new in v1.1.0

- **AuditFlow templates** — save a discovery run, pull current inventory hosts into a one-shot target list, and schedule it.
- **Local TOTP MFA** — authenticator-app MFA for local accounts.
- **Role-based scan limits** — operators and admins have different maximum CIDR sizes.
- **Report packs and host metadata** — richer report packages, the waiver workflow, and host site, environment, and criticality.
- **Demo stand** — a guest demo mode with its own login and idle session limits.

## What's new in v1.0.0

v1.0.0 is the first numbered platform release: the on-prem compliance cycle in one UI.

- **Compliance cycle** — import profiles, run checks over SSH, WinRM, Ansible, Python, OpenSCAP, and Netmiko, then report, remediate, and re-audit.
- **AuditFlow** — scan a range, fingerprint the OS, match a profile, and run the selected checks.
- **Reports** — HTML, PDF, and CSV, plus drift, diff, compare, and trends.
- **On-prem stack** — FastAPI, Celery, PostgreSQL, Redis, React, and Keycloak in Docker Compose.

# Architecture

SecAudit separates the **control plane** (API, UI, identity) from **execution** (Celery workers). The API accepts work, persists state, and enqueues tasks; workers reach managed hosts and write results back. Shared domain logic lives in `secaudit_core` so API and workers stay consistent.


| Layer | Responsibility |
|-------|----------------|
| **Frontend** | Operator UI for jobs, hosts, profiles, reports, and settings |
| **API** | AuthZ, REST / WebSocket, scheduling hooks, migrations (Alembic) |
| **Workers** | Compliance, remediation, inventory, and maintenance queues; beat for periodic tasks |
| **Data store** | PostgreSQL for durable state; Redis for broker, locks, and short-lived keys |
| **Identity** | Keycloak OIDC and/or local DB users |
| **Shared core** | `packages/secaudit_core` — policies, executors helpers, notifications, egress controls |

# Repository layout

| Path | What you will find |
|------|--------------------|
| `api/` | FastAPI app, routers, and Alembic migrations |
| `workers/` | Celery app, task entrypoints, and host executors |
| `frontend/` | React SPA |
| `packages/secaudit_core/` | Shared library used by API and workers |
| `deploy/` | Production Docker Compose and Helm chart |
| `infra/` | Lab Keycloak realm, Redis Sentinel, observability configs |
| `docs/` | Getting started, production, ops, secrets, backup |
| `profiles/` | Mount point for your compliance catalog (packages are not shipped in-repo) |

# Getting started

Requirements: Docker Engine 24+ with Compose v2, about 4 GB RAM for the lab stack.

Compliance packages are **not** included in this repository. Keep the `profiles/` folder (see [profiles/README.md](profiles/README.md)) and place packages there, or set `PROFILES_SOURCE_PATH`.

```bash
git clone https://github.com/secauditplatform/SecAudit-Platform.git
cd SecAudit-Platform
cp .env.example .env
docker compose up --build
```

| URL | Purpose |
|-----|---------|
| http://localhost:5173 | Web UI |
| http://localhost:8000/docs | API (Swagger) |
| http://localhost:8080 | Keycloak Admin |

Lab Keycloak users (`infra/keycloak/secaudit-realm.json`): `admin` / `admin` and `dev` / `dev`. That realm uses open redirect URIs and is **not** for production.

Optional first local admin when `LOCAL_AUTH_ENABLED=true`:

```env
LOCAL_AUTH_ENABLED=true
BOOTSTRAP_ADMIN_USERNAME=platform-admin
BOOTSTRAP_ADMIN_PASSWORD=replace-with-a-strong-password
```

Remove `BOOTSTRAP_ADMIN_*` after the first login. Full variable list: [.env.example](.env.example).

Step-by-step walkthrough: [docs/en/getting-started.md](docs/en/getting-started.md).

> The root Compose file is for local development only. For production use the paths below.

# Production

## Docker Compose

Standalone stack under [`deploy/compose`](deploy/compose) — do **not** mix with the root lab `docker-compose.yml`:

```bash
cd deploy/compose
cp .env.production.example .env
# Edit .env — set every required secret / URL

docker compose -f docker-compose.prod.yml --env-file .env up -d --build
```

- UI: `http://<host>:8080` (or `FRONTEND_PUBLISH_PORT`)
- API health: `http://127.0.0.1:8000/api/v1/health/live`
- Scale workers: `docker compose -f docker-compose.prod.yml --env-file .env up -d --scale worker=3` (keep a **single** `beat`)

Details: [deploy/compose/README.md](deploy/compose/README.md) · [docs/production-guide.md](docs/production-guide.md)

## Helm (Kubernetes)

Chart: [`deploy/helm/secaudit`](deploy/helm/secaudit)

Expects **external** PostgreSQL, Redis (with AUTH), and Keycloak, plus published images (`secaudit/api`, `secaudit/worker`, `secaudit/frontend`).

```bash
helm upgrade --install secaudit deploy/helm/secaudit \
  --namespace secaudit --create-namespace \
  --set secrets.secretKey="$(openssl rand -hex 32)" \
  --set secrets.postgresPassword='...' \
  --set secrets.redisPassword='...' \
  --set secrets.metricsBearerToken="$(openssl rand -hex 24)" \
  --set secrets.secretsFernetAllowedInProduction=true \
  --set externalDatabase.host=postgres.db.svc \
  --set externalRedis.host=redis.cache.svc \
  --set config.keycloakUrl=https://keycloak.example.com \
  --set config.keycloakIssuer=https://keycloak.example.com/realms/secaudit \
  --set config.corsOrigins=https://secaudit.example.com \
  --set config.frontendBaseUrl=https://secaudit.example.com
```

Full chart options: [deploy/helm/secaudit/README.md](deploy/helm/secaudit/README.md) · [docs/production-guide.md](docs/production-guide.md)

# Documentation

| Document | Description |
|----------|-------------|
| [docs/en/getting-started.md](docs/en/getting-started.md) | First lab bring-up |
| [docs/production-guide.md](docs/production-guide.md) | Production checklist (Compose / Helm) |
| [docs/ops-runbook.md](docs/ops-runbook.md) | Day-2 operations |
| [docs/secrets-howto.md](docs/secrets-howto.md) | Secrets and bootstrap |
| [docs/backup-restore-runbook.md](docs/backup-restore-runbook.md) | Backup and restore |
| [profiles/README.md](profiles/README.md) | Profile package layout |
| [deploy/compose/README.md](deploy/compose/README.md) | Production Compose |
| [deploy/helm/secaudit/README.md](deploy/helm/secaudit/README.md) | Helm install and secrets |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting |

# Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). Do not open public issues for security bugs.

# License

Copyright 2026 secauditplatform@proton.me.

Licensed under the [Functional Source License 1.1, ALv2 Future License](LICENSE) (`FSL-1.1-ALv2`). See [NOTICE](NOTICE). Free for any purpose except a Competing Use — internal use, including commercial, needs no license and no payment. Two years after each release, that version is also available under Apache-2.0.
