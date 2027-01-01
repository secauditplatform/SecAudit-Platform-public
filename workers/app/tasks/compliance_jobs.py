from __future__ import annotations

"""SCAP, playbook, profile, and network compliance runs.

The helpers they call stay in app.tasks.compliance. That module copies its
globals here after they exist, so these functions keep the same names.
"""

def _note_host(job_run_id: int):
    def on_finished(host, _result, exc) -> None:
        from secaudit_core.run_progress import finish_run_host

        with SessionLocal() as progress_db:
            finish_run_host(progress_db, job_run_id, host.id, crashed=exc is not None)
            progress_db.commit()

    return on_finished


def _run_script_hashes(job_run: JobRun) -> dict[str, str] | None:
    """script_hashes captured with the profile snapshot; None when absent."""
    snapshot = job_run.profile_snapshot if isinstance(job_run.profile_snapshot, dict) else {}
    hashes = snapshot.get("script_hashes")
    return hashes if isinstance(hashes, dict) else None


def _verify_script_unchanged(script_path, script_file: str, hashes: dict[str, str] | None) -> None:
    """Raise before executing when the script file differs from the run's captured hash."""
    import hashlib

    expected = (hashes or {}).get(script_file)
    if not expected:
        return
    try:
        actual = hashlib.sha256(script_path.read_bytes()).hexdigest()
    except OSError as exc:
        raise ValueError(f"Check script is unreadable: {script_file}: {exc}") from exc
    if actual != expected:
        raise ValueError(f"Check script changed during the run (sha256 mismatch): {script_file}")


def _run_scap_profile_job(
    db: Session,
    job: Job,
    job_run: JobRun,
    profile: Profile,
    hosts: list[Host],
    package_dir: Path,
    benchmark_path: Path,
    *,
    mode: str = "xccdf",
    allowed: set[str] | None = None,
) -> tuple[int, list[str]]:
    """Evaluate an XCCDF/OVAL profile via OpenSCAP on target hosts (script fallback for SCE)."""
    content_files = (
        [benchmark_path]
        if mode == "oval"
        else resolve_scap_content_files(package_dir, benchmark_path)
    )
    profile_id = (
        resolve_scap_profile_id(package_dir, db_profile_id=profile.scap_profile_id)
        if mode == "xccdf"
        else None
    )
    engine_label = "OVAL" if mode == "oval" else "OpenSCAP"
    result_kind = "oval" if mode == "oval" else "xccdf"

    db_rules = db.execute(select(Rule).where(Rule.profile_id == profile.id)).scalars().all()
    rules_payload = [
        {
            "tech_name": rule.tech_name,
            "scap_rule_id": rule.scap_rule_id,
            "title": rule.title,
        }
        for rule in db_rules
    ]
    expanded_allowed = normalize_allowed_ids(allowed) if allowed is not None else None
    selected_scap_ids: list[str] | None = None
    if expanded_allowed is not None:
        selected = [
            str(rule.scap_rule_id).strip()
            for rule in db_rules
            if rule.scap_rule_id
            and (
                rule.tech_name in expanded_allowed
                or any(k in expanded_allowed for k in rule_identity_keys(rule.tech_name or ""))
            )
        ]
        all_scap = [str(rule.scap_rule_id).strip() for rule in db_rules if rule.scap_rule_id]
        if selected and len(selected) < len(all_scap):
            selected_scap_ids = selected

    scripts = db.execute(
        select(CheckScript).where(
            CheckScript.profile_id == profile.id,
            CheckScript.script_kind == ScriptKind.AUDIT,
        )
    ).scalars().all()
    if job.execution_type is not None:
        scripts = [script for script in scripts if script.execution_type == job.execution_type]
    audit_script = select_active_scripts(scripts)[0] if scripts else None
    requires_service = bool(audit_script) and _scripts_need_service_credentials(
        package_dir, [audit_script.script_file]
    )
    script_hashes = _run_script_hashes(job_run)

    job_run_id = job_run.id
    raw_limit = _raw_output_limit()

    def process_host(host: Host) -> tuple[int, list[str]]:
        with SessionLocal() as host_db:
            if _is_run_cancelled(host_db, job_run_id):
                raise InterruptedError("Job run cancelled")

            host_errors: list[str] = []
            scap_outcomes: dict[str, str] = {}
            raw_oscap = ""
            script_parsed: list[dict] = []

            winrm_cred = next(
                (item for item in linked_credentials(host) if item.credential_type == CredentialType.WINRM),
                None,
            )
            try:
                username, password, private_key, key_passphrase, ssh_cred = _host_ssh_credentials(host)
            except ValueError as exc:
                if winrm_cred is None:
                    message = str(exc)
                    publish_job_log(job_run_id, f"ERROR [{host.name}]: {message}", level="error")
                    upsert_check_result(
                        host_db,
                        job_run_id=job_run_id,
                        host_id=host.id,
                        rule_tech_name="EXEC_ERROR",
                        status=CheckStatus.ERROR,
                        message=message,
                    )
                    host_db.commit()
                    return 1, [f"{host.name}: {message}"]
                username = winrm_cred.username or "Administrator"
                password = _credential_secret(winrm_cred)
                private_key = None
                key_passphrase = None
                ssh_cred = None

            become = _become_kwargs(ssh_cred) if ssh_cred is not None else {}
            tailoring = None if mode == "oval" else _tailoring_file(db, job, profile, profile_id)
            publish_job_log(
                job_run_id,
                f"[{host.name}] {engine_label} eval: {benchmark_path.name}"
                + (f" (profile {profile_id})" if profile_id else ""),
            )
            try:
                if ssh_cred is None and winrm_cred is not None:
                    from app.executors.oscap_exec import run_oscap_eval_over_winrm

                    scap_outcomes, raw_oscap = run_oscap_eval_over_winrm(
                        hostname=host.hostname.strip(),
                        port=host.port,
                        username=username,
                        password=password or "",
                        benchmark_path=benchmark_path,
                        content_files=content_files,
                        profile_id=profile_id,
                        winrm_auth=getattr(winrm_cred, "winrm_auth", None),
                        rule_ids=selected_scap_ids,
                    )
                elif mode == "oval":
                    scap_outcomes, raw_oscap = run_oval_eval_over_ssh(
                        hostname=host.hostname.strip(),
                        port=host.port,
                        username=username,
                        password=password,
                        private_key=private_key,
                        oval_path=benchmark_path,
                        known_hosts_entry=_host_known_hosts_entry(host),
                        key_passphrase=key_passphrase,
                        rule_ids=selected_scap_ids,
                        **become,
                    )
                else:
                    scap_outcomes, raw_oscap = run_oscap_eval_over_ssh(
                        hostname=host.hostname.strip(),
                        port=host.port,
                        username=username,
                        password=password,
                        private_key=private_key,
                        benchmark_path=benchmark_path,
                        content_files=content_files,
                        profile_id=profile_id,
                        known_hosts_entry=_host_known_hosts_entry(host),
                        key_passphrase=key_passphrase,
                        rule_ids=selected_scap_ids,
                        tailoring_file=tailoring,
                        **become,
                    )
                publish_job_log(
                    job_run_id,
                    f"[{host.name}] {engine_label} returned {len(scap_outcomes)} results",
                )
            except OscapNotAvailableError as exc:
                publish_job_log(job_run_id, f"[{host.name}] {exc}", level="warning")
                host_errors.append(f"{host.name}: {exc}")
            except InterruptedError:
                raise
            except Exception as exc:
                reraise_if_transient(exc)
                message = str(exc).strip() or "OpenSCAP evaluation failed"
                publish_job_log(job_run_id, f"ERROR [{host.name}]: {message}", level="error")
                host_errors.append(f"{host.name}: {message}")

            if audit_script is not None:
                script_path = resolve_script_under_package(package_dir, audit_script.script_file)
                rules = _load_interpreter_rules(host_db, audit_script)
                try:
                    _verify_script_unchanged(script_path, audit_script.script_file, script_hashes)
                    service_env = _service_env_for_profile(
                        host, profile, requires_service=requires_service
                    )
                    output = _execute_check(
                        host,
                        script_path,
                        audit_script.execution_type,
                        job_run_id,
                        extra_env=_merge_extra_env(
                            service_env, _rules_allowlist_env(allowed), _variable_env(db, job, profile)
                        ),
                        package_dir=package_dir,
                        script_file=audit_script.script_file,
                        allowed=allowed,
                    )
                    script_parsed = apply_interpreter_rules(output, rules)
                except InterruptedError:
                    raise
                except Exception as exc:
                    reraise_if_transient(exc)
                    host_errors.append(f"{host.name}: script fallback failed: {exc}")
                    publish_job_log(
                        job_run_id,
                        f"ERROR [{host.name}]: script fallback failed: {exc}",
                        level="error",
                    )

            merged_all = merge_scap_and_script_results(
                db_rules=rules_payload,
                scap_outcomes=scap_outcomes,
                script_results=script_parsed,
                result_kind=result_kind,
            )
            merged = _filter_rule_results(merged_all, allowed)
            if not merged_all and not scap_outcomes and not script_parsed:
                upsert_check_result(
                    host_db,
                    job_run_id=job_run_id,
                    host_id=host.id,
                    rule_tech_name="OSCAPI_ERROR",
                    status=CheckStatus.ERROR,
                    message="No OpenSCAP or script results produced",
                    raw_output=raw_oscap[:raw_limit] if raw_oscap else None,
                )
                host_db.commit()
                return 1, host_errors or [f"{host.name}: no SCAP results"]

            host_results = 0
            for item in merged:
                upsert_check_result(
                    host_db,
                    job_run_id=job_run_id,
                    host_id=host.id,
                    rule_tech_name=item["tech_name"],
                    status=_safe_status(item["status"]),
                    message=item["message"],
                    raw_output=(raw_oscap or "")[:raw_limit] or None,
                )
                host_results += 1

            host_db.commit()
            return host_results, host_errors

    host_results = run_hosts_parallel(
        hosts,
        settings.job_host_concurrency_for(len(hosts)),
        _locked_process_host(job_run_id, process_host),
        should_cancel=lambda: _is_run_cancelled(db, job_run_id),
        on_finished=_note_host(job_run_id),
    )
    results_count = sum(count for count, _ in host_results)
    errors = [err for _, errs in host_results for err in errs]
    return results_count, errors


def _playbook_credentials(host: Host) -> dict | None:
    cred = _primary_credential(host)
    if not cred:
        return None

    secret = _credential_secret(cred)
    credentials: dict[str, str] = {}
    if cred.username:
        credentials["username"] = cred.username

    if cred.credential_type == CredentialType.SSH_PASSWORD:
        credentials["password"] = secret
    elif cred.credential_type == CredentialType.SSH_KEY:
        credentials["private_key"] = secret
        key_passphrase = ssh_auth_from_credential(cred, secret, settings)[2]
        if key_passphrase:
            credentials["key_passphrase"] = key_passphrase
    elif cred.credential_type == CredentialType.WINRM:
        credentials["password"] = secret

    if not getattr(cred, "skip_become", False):
        become = _become_kwargs(cred)
        if become.get("become_method"):
            credentials["become_method"] = become["become_method"] or ""
            credentials["become_username"] = become.get("become_username") or "root"
            if become.get("become_password"):
                credentials["become_password"] = become["become_password"] or ""

    return credentials or None


def _run_playbook_job(
    db: Session,
    job: Job,
    job_run: JobRun,
    hosts: list[Host],
    *,
    connection_mode: str = "auto",
    check_mode: bool = False,
    allowed: set[str] | None = None,
) -> tuple[int, list[str]]:
    playbook = db.get(Playbook, job.playbook_id)
    if not playbook:
        raise ValueError("Playbook not found")

    mode_label = " in check mode (--check --diff)" if check_mode else ""
    publish_job_log(job_run.id, f"Running Ansible playbook{mode_label}: {playbook.name}")
    job_run_id = job_run.id
    playbook_content = upgrade_connectivity_check_content(playbook.content)
    raw_limit = _raw_output_limit()
    if allowed is None and playbook.profile_id:
        version = _resolve_profile_version(db, job, job_run)
        allowed = _allowed_rule_names(version)
    rules_env = _rules_allowlist_env(allowed)
    playbook_tags = sorted(allowed) if allowed else None

    package_dir: Path | None = None
    if playbook.profile_id:
        profile = db.get(Profile, playbook.profile_id)
        if profile is not None:
            rules_env = _merge_extra_env(rules_env, _variable_env(db, job, profile))
        if profile and profile.package_path:
            candidate = Path(profile.package_path)
            if candidate.is_dir():
                package_dir = candidate
    sidecar_files = load_playbook_sidecar_files(playbook_content, package_dir)
    if sidecar_files:
        publish_job_log(
            job_run.id,
            f"Attached package scripts for Ansible script module: {', '.join(sorted(sidecar_files))}",
        )
    else:
        missing_refs = extract_script_module_refs(playbook_content)
        if missing_refs:
            publish_job_log(
                job_run.id,
                "WARNING: playbook references script module file(s) "
                f"{', '.join(missing_refs)} but they were not found under the profile package",
                level="warning",
            )

    def process_host(host: Host) -> tuple[int, list[str]]:
        with SessionLocal() as host_db:
            if _is_run_cancelled(host_db, job_run_id):
                raise InterruptedError("Job run cancelled")

            if not linked_credentials(host):
                message = f"Host '{host.name}' has no credential assigned"
                publish_job_log(job_run_id, f"ERROR [{host.name}]: {message}", level="error")
                upsert_check_result(
                    host_db,
                    job_run_id=job_run_id,
                    host_id=host.id,
                    rule_tech_name="PLAYBOOK_ERROR",
                    status=CheckStatus.ERROR,
                    message=message,
                    raw_output=message,
                )
                host_db.commit()
                return 1, [f"{host.name}: {message}"]

            publish_job_log(
                job_run_id,
                f"[{host.name}] Starting playbook (connection_mode={connection_mode}"
                f"{', check_mode=true' if check_mode else ''})",
            )
            inventory = [_host_inventory_entry(host)]
            credentials = _playbook_credentials(host)
            content = playbook_content
            if getattr(_primary_credential(host), "skip_become", False):
                content = playbook_without_become(playbook_content)
                publish_job_log(
                    job_run_id,
                    f"[{host.name}] Running as the login user, without sudo",
                )

            try:
                output = run_playbook(
                    content,
                    inventory,
                    credentials=credentials,
                    connection_mode=connection_mode,  # type: ignore[arg-type]
                    sidecar_files=sidecar_files,
                    check_mode=check_mode,
                    tags=playbook_tags,
                    extravars=rules_env,
                )
                publish_job_log(job_run_id, f"[{host.name}] Playbook finished successfully")
                results_written = _persist_playbook_host_results(
                    host_db,
                    job_run_id=job_run_id,
                    host_id=host.id,
                    output=output,
                    raw_limit=raw_limit,
                    ok=True,
                    allowed=allowed,
                )
                host_db.commit()
                return results_written, []
            except InterruptedError:
                raise
            except Exception as exc:
                reraise_if_transient(exc)
                message = str(exc).strip() or "Playbook execution failed"
                output = message
                if isinstance(exc, AnsiblePlaybookError) and exc.output:
                    output = f"{message}\n{exc.output}".strip()
                publish_job_log(job_run_id, f"ERROR [{host.name}]: {message}", level="error")
                results_written = _persist_playbook_host_results(
                    host_db,
                    job_run_id=job_run_id,
                    host_id=host.id,
                    output=output,
                    raw_limit=raw_limit,
                    ok=False,
                    error_message=message.split("\n", 1)[0][:500],
                    allowed=allowed,
                )
                host_db.commit()
                return results_written, [f"{host.name}: {message.split(chr(10), 1)[0]}"]

    host_results = run_hosts_parallel(
        hosts,
        settings.job_host_concurrency_for(len(hosts)),
        _locked_process_host(job_run_id, process_host),
        should_cancel=lambda: _is_run_cancelled(db, job_run_id),
        on_finished=_note_host(job_run_id),
    )
    results_count = sum(count for count, _ in host_results)
    errors = [err for _, errs in host_results for err in errs]
    return results_count, errors


def _run_profile_job(
    db: Session,
    job: Job,
    job_run: JobRun,
    profile: Profile,
    hosts: list[Host],
    allowed: set[str] | None = None,
) -> tuple[int, list[str]]:
    package_dir = Path(profile.package_path) if profile.package_path else Path(settings.profiles_path)

    if profile.source_format == "xccdf":
        benchmark_path = resolve_scap_benchmark_path(package_dir)
        if benchmark_path is not None:
            publish_job_log(
                job_run.id,
                f"Using OpenSCAP executor for XCCDF profile '{profile.profile_name}'",
            )
            return _run_scap_profile_job(
                db, job, job_run, profile, hosts, package_dir, benchmark_path,
                mode="xccdf", allowed=allowed,
            )

    if profile.source_format == "oval":
        oval_path = resolve_oval_path(package_dir)
        if oval_path is not None:
            publish_job_log(
                job_run.id,
                f"Using OpenSCAP OVAL evaluator for profile '{profile.profile_name}'",
            )
            return _run_scap_profile_job(
                db, job, job_run, profile, hosts, package_dir, oval_path,
                mode="oval", allowed=allowed,
            )

    scripts = db.execute(
        select(CheckScript).where(
            CheckScript.profile_id == profile.id,
            CheckScript.script_kind == ScriptKind.AUDIT,
        )
    ).scalars().all()
    if job.execution_type is not None:
        filtered = [script for script in scripts if script.execution_type == job.execution_type]
        if filtered:
            scripts = filtered
        elif scripts:
            # Legacy network jobs forced ANSIBLE while package scripts are PYTHON.
            publish_job_log(
                job_run.id,
                (
                    f"No {job.execution_type.value} audit scripts for profile "
                    f"'{profile.profile_name}'; using available scripts"
                ),
                level="warning",
            )
    scripts = select_active_scripts(scripts)
    package_dir = Path(profile.package_path) if profile.package_path else Path(settings.profiles_path)
    requires_service = _scripts_need_service_credentials(
        package_dir, [script.script_file for script in scripts]
    )
    script_hashes = _run_script_hashes(job_run)
    job_run_id = job_run.id
    raw_limit = _raw_output_limit()
    # Raw output is stored once per (run, host) instead of per rule row (R&D 3.3.4).
    raw_parts: list[str] = []

    def process_host(host: Host) -> tuple[int, list[str]]:
        with SessionLocal() as host_db:
            if _is_run_cancelled(host_db, job_run_id):
                raise InterruptedError("Job run cancelled")

            host_results = 0
            host_errors: list[str] = []
            config_env = (
                _network_script_extra_env(host_db, job, host)
                if job.scope == JobScope.NETWORK
                else {}
            )
            config_path = Path(config_env["SECAUDIT_CONFIG_FILE"]) if config_env.get("SECAUDIT_CONFIG_FILE") else None
            try:
                service_env = _service_env_for_profile(
                    host, profile, requires_service=requires_service
                )
            except ValueError as exc:
                message = str(exc)
                publish_job_log(job_run_id, f"ERROR [{host.name}]: {message}", level="error")
                upsert_check_result(
                    host_db,
                    job_run_id=job_run_id,
                    host_id=host.id,
                    rule_tech_name="EXEC_ERROR",
                    status=CheckStatus.ERROR,
                    message=message,
                )
                host_db.commit()
                return 1, [f"{host.name}: {message}"]
            merged_env = _merge_extra_env(
                config_env, service_env, _rules_allowlist_env(allowed), _variable_env(db, job, profile)
            )
            try:
                for script in scripts:
                    if _is_run_cancelled(host_db, job_run_id):
                        raise InterruptedError("Job run cancelled")
                    script_path = resolve_script_under_package(package_dir, script.script_file)
                    rules = _load_interpreter_rules(host_db, script)

                    try:
                        _verify_script_unchanged(script_path, script.script_file, script_hashes)
                        output = _execute_check(
                            host,
                            script_path,
                            script.execution_type,
                            job_run_id,
                            extra_env=merged_env,
                            package_dir=package_dir,
                            script_file=script.script_file,
                            allowed=allowed,
                        )
                    except InterruptedError:
                        raise
                    except Exception as exc:
                        reraise_if_transient(exc)
                        host_errors.append(f"{host.name}: {exc}")
                        publish_job_log(job_run_id, f"ERROR [{host.name}]: {exc}", level="error")
                        upsert_check_result(
                            host_db,
                            job_run_id=job_run_id,
                            host_id=host.id,
                            rule_tech_name="EXEC_ERROR",
                            status=CheckStatus.ERROR,
                            message=str(exc),
                        )
                        host_results += 1
                        continue

                    try:
                        raw_parts.append(output)
                        parsed_all = apply_interpreter_rules(output, rules, deadline_seconds=30)
                    except InterpreterTimeoutError as exc:
                        upsert_check_result(
                            host_db,
                            job_run_id=job_run_id,
                            host_id=host.id,
                            rule_tech_name="EXEC_ERROR",
                            status=CheckStatus.ERROR,
                            message=f"Regex parsing timed out: {exc}",
                        )
                        host_results += 1
                        continue
                    parsed = _filter_rule_results(parsed_all, allowed)
                    if not parsed_all:
                        if allowed is not None:
                            # Subset/no-op runs may emit no RULE lines by design.
                            continue
                        upsert_check_result(
                            host_db,
                            job_run_id=job_run_id,
                            host_id=host.id,
                            rule_tech_name="PARSE_ERROR",
                            status=CheckStatus.ERROR,
                            message="No check results parsed from script output",
                            raw_output=output[:raw_limit],
                        )
                        host_results += 1
                        continue

                    for item in parsed:
                        upsert_check_result(
                            host_db,
                            job_run_id=job_run_id,
                            host_id=host.id,
                            rule_tech_name=item["tech_name"],
                            status=_safe_status(item["status"]),
                            message=item["message"],
                        )
                        host_results += 1

                if raw_parts:
                    from secaudit_core.models import CheckOutput
                    combined = "\n".join(raw_parts)[:raw_limit]
                    out = CheckOutput(job_run_id=job_run_id, host_id=host.id, output=combined)
                    host_db.add(out)
                    host_db.flush()
                    host_db.execute(
                        update(CheckResult)
                        .where(
                            CheckResult.job_run_id == job_run_id,
                            CheckResult.host_id == host.id,
                        )
                        .values(output_id=out.id)
                    )
                host_db.commit()
                return host_results, host_errors
            finally:
                # Close the per-host SSH connection cache entry (R&D 3.3.2).
                from app.executors.ssh import release_host_connections

                release_host_connections()
                if config_path is not None:
                    try:
                        config_path.unlink(missing_ok=True)
                    except OSError:
                        pass

    host_results = run_hosts_parallel(
        hosts,
        settings.job_host_concurrency_for(len(hosts)),
        _locked_process_host(job_run_id, process_host),
        should_cancel=lambda: _is_run_cancelled(db, job_run_id),
        on_finished=_note_host(job_run_id),
    )
    results_count = sum(count for count, _ in host_results)
    errors = [err for _, errs in host_results for err in errs]
    return results_count, errors


def _run_network_compliance_job(
    db: Session,
    job: Job,
    job_run: JobRun,
    hosts: list[Host],
    allowed: set[str] | None = None,
) -> tuple[int, list[str]]:
    mode = job.network_check_mode or NetworkCheckMode.BOTH
    configs = db.execute(
        select(NetworkDeviceConfig).where(NetworkDeviceConfig.job_id == job.id)
    ).scalars().all()
    results_count = 0
    errors: list[str] = []

    # Parallel per-host sessions (R&D 3.3.8): network jobs no longer walk hosts
    # one by one. Each worker thread opens its own session and re-loads configs.
    job_id = job.id
    job_run_id = job_run.id
    db.commit()

    def process_host(host: Host) -> tuple[int, list[str]]:
        with SessionLocal() as host_db:
            configs = list(
                host_db.execute(
                    select(NetworkDeviceConfig).where(NetworkDeviceConfig.job_id == job_id)
                ).scalars().all()
            )
            fresh_job = host_db.get(Job, job_id)
            fresh_run = host_db.get(JobRun, job_run_id)
            crashed = False
            try:
                ok, detail = host_tcp_ready(host)
                if not ok:
                    skipped, _ = _skip_host_unreachable(job_run_id, host, detail)
                    host_db.commit()
                    return skipped, []
                with hold_host_lock(settings, host.id, label=f"job_run:{job_run_id}") as acquired:
                    if not acquired:
                        skipped, _ = _skip_host_busy(job_run_id, host)
                        host_db.commit()
                        return skipped, []
                    host_results, host_errors = _network_compliance_for_host(
                        host_db,
                        job=fresh_job,
                        job_run=fresh_run,
                        host=host,
                        configs=configs,
                        mode=mode,
                        allowed=allowed,
                    )
                    host_db.commit()
                    return host_results, host_errors
            except Exception:
                crashed = True
                raise
            finally:
                _note_host(job_run_id)(host, None, Exception("crashed") if crashed else None)

    host_results = run_hosts_parallel(
        hosts,
        settings.job_host_concurrency_for(len(hosts)),
        process_host,
        should_cancel=lambda: _is_run_cancelled(db, job_run.id),
    )
    results_count = sum(count for count, _ in host_results)
    errors = [err for _, errs in host_results for err in errs]
    return results_count, errors


def _network_compliance_for_host(
    db: Session,
    *,
    job: Job,
    job_run: JobRun,
    host: Host,
    configs: list,
    mode: NetworkCheckMode,
    allowed: set[str] | None,
) -> tuple[int, list[str]]:
    results_count = 0
    errors: list[str] = []
    host_configs = [c for c in configs if c.host_id in (None, host.id)]
    config_text: str | None = None
    vendor: NetworkVendor = NetworkVendor.GENERIC

    if mode in {NetworkCheckMode.CONFIG_UPLOAD, NetworkCheckMode.BOTH} and host_configs:
        latest = host_configs[0]
        config_text = decrypt_stored_text(latest.content, settings)
        vendor = latest.vendor
        publish_job_log(job_run.id, f"Parsing uploaded config for {host.name} ({latest.filename})")

    if config_text is None and mode in {NetworkCheckMode.REMOTE, NetworkCheckMode.BOTH}:
        from secaudit_core.network_vendor_registry import resolve_host_vendor

        ssh_creds = [
            cred
            for cred in linked_credentials(host)
            if cred.credential_type in (CredentialType.SSH_PASSWORD, CredentialType.SSH_KEY)
        ]
        if not ssh_creds:
            return 0, [f"{host.name}: remote network check requires ssh_password or ssh_key credential"]
        vendor = resolve_host_vendor(host)
        if vendor == NetworkVendor.GENERIC and host_configs:
            vendor = host_configs[0].vendor
        last_error: Exception | None = None
        for cred in ssh_creds:
            secret = _credential_secret(cred)
            username = cred.username or "admin"
            password, private_key, key_passphrase = ssh_auth_from_credential(cred, secret, settings)
            try:
                config_text = fetch_running_config(
                    hostname=host.hostname.strip(),
                    port=host.port,
                    username=username,
                    password=password,
                    private_key=private_key,
                    key_passphrase=key_passphrase,
                    known_hosts_entry=host.ssh_known_hosts_entry,
                    vendor=vendor,
                    transport=host.network_transport,
                )
                publish_job_log(
                    job_run.id,
                    f"Fetched running-config from {host.name} via {host.network_transport or 'cli'}",
                )
                last_error = None
                break
            except Exception as exc:
                reraise_if_transient(exc)
                last_error = exc
                publish_job_log(
                    job_run.id,
                    f"[{host.name}] Netmiko auth failed with {cred.name}: {exc}",
                    level="warning",
                )
        if last_error is not None:
            return 0, [f"{host.name}: remote fetch failed: {last_error}"]

    if not config_text:
        return 0, [
            f"{host.name}: no configuration available (upload config or enable remote mode)"
        ]

    parsed = parse_network_config(config_text, vendor)
    for check in parsed.checks:
        if allowed is not None and check.rule_tech_name not in allowed:
            continue
        upsert_check_result(
            db,
            job_run_id=job_run.id,
            host_id=host.id,
            rule_tech_name=check.rule_tech_name,
            status=check.status,
            message=check.message,
            raw_output=config_text[:2000],
        )
        results_count += 1
    return results_count, errors

