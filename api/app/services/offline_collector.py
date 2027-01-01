"""Offline collector: a signed archive for air-gapped hosts.

``build_collector`` packs the profile's scripts plus a launcher (``run.sh`` on
Linux/UNIX, ``run.ps1`` on Windows). The launcher checks those scripts, runs
the profile's compliance checks, and writes a results archive.

``import_bundle`` accepts that results archive (or the JSON inside it). The
Ed25519 signature and the rebuilt-launcher hash are verified before anything
is parsed, the host is matched by hostname (or created as ad-hoc ephemeral),
and results are interpreted with the same interpreter the central worker uses.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import io
import json
import secrets
import tarfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from cryptography.hazmat.primitives import serialization
from secaudit_core.evidence_signing import (
    load_or_create_private_key,
    signature_b64,
)
from secaudit_core.enums import CheckStatus, ExecutionType, JobStatus, ScriptKind
from secaudit_core.evidence_profile import profile_snapshot_from_profile
from secaudit_core.interpreter import apply_interpreter_rules
from secaudit_core.models import (
    CheckResult,
    CheckScript,
    CollectorEnrollment,
    CollectorImport,
    Host,
    InterpreterRule,
    Job,
    JobRun,
    Profile,
    ProfileVersion,
)
from secaudit_core.script_selection import select_active_scripts
from secaudit_core.zones import zone_rules_env

from app.core.auth import AuthUser
from app.core.config import settings

BUNDLE_SCHEMA = "secaudit-bundle/1"
RAW_OUTPUT_LIMIT = 16000
MAX_BUNDLE_BYTES = 25_000_000
OS_EXECUTION: dict[str, ExecutionType] = {
    "linux": ExecutionType.SSH,
    "windows": ExecutionType.WINRM,
}


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class CollectorInputs:
    profile: Profile
    version: ProfileVersion | None
    os_kind: str
    execution: ExecutionType
    package_files: dict[str, bytes]
    rules_env: dict[str, str] | None
    script_files: list[str]


async def gather_collector_inputs(
    db: AsyncSession, profile_id: int, os_kind: str, version_id: int | None = None
) -> CollectorInputs:
    execution = OS_EXECUTION.get(os_kind)
    if execution is None:
        raise HTTPException(status_code=400, detail="os must be 'linux' or 'windows'")
    profile = await db.get(Profile, profile_id)
    if profile is None:
        raise HTTPException(status_code=404, detail="Profile not found")

    version: ProfileVersion | None = None
    if version_id is not None:
        version = await db.get(ProfileVersion, version_id)
        if version is None or version.profile_id != profile_id:
            raise HTTPException(status_code=404, detail="Profile version not found")
    else:
        version = (
            await db.execute(
                select(ProfileVersion)
                .where(
                    ProfileVersion.profile_id == profile_id,
                    ProfileVersion.is_active.is_(True),
                )
                .order_by(ProfileVersion.number.desc())
            )
        ).scalars().first()

    package_dir = Path(profile.package_path) if profile.package_path else Path(settings.profiles_path)
    if not package_dir.is_dir():
        raise HTTPException(status_code=409, detail="Profile package directory not found")

    package_files = _deterministic_package_files(package_dir)
    if not package_files:
        raise HTTPException(status_code=409, detail="Profile package is empty")

    scripts = list(
        (
            await db.execute(
                select(CheckScript).where(
                    CheckScript.profile_id == profile_id,
                    CheckScript.script_kind == ScriptKind.AUDIT,
                )
            )
        ).scalars().all()
    )
    # Only the compliance script for this platform: SSH on Linux/UNIX, WinRM on Windows.
    scripts = [s for s in scripts if s.execution_type == execution]
    scripts = select_active_scripts(scripts)
    script_files = sorted({s.script_file for s in scripts})
    if not script_files:
        raise HTTPException(
            status_code=409,
            detail=f"Profile has no {execution.value} audit scripts for a collector",
        )
    missing = [name for name in script_files if name not in package_files]
    if missing:
        raise HTTPException(
            status_code=409,
            detail=f"Audit script not in the profile package: {', '.join(missing)}",
        )
    # The archive carries only the compliance scripts the launcher runs.
    package_files = {name: package_files[name] for name in script_files}

    allowed = set(version.requirement_ids) if version is not None else None
    return CollectorInputs(
        profile=profile,
        version=version,
        os_kind=os_kind,
        execution=execution,
        package_files=package_files,
        rules_env=zone_rules_env(allowed),
        script_files=script_files,
    )


def _sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _compliance_files(inputs: CollectorInputs) -> dict[str, bytes]:
    return {
        name: inputs.package_files[name]
        for name in inputs.script_files
        if name in inputs.package_files
    }


def _expect_lines_sh(files: dict[str, bytes]) -> str:
    return "\n".join(
        f"expect_sha {_sh_quote(name)} {_sh_quote(_sha256_hex(files[name]))}"
        for name in sorted(files)
    )


def _expect_lines_ps(files: dict[str, bytes]) -> str:
    return "\n".join(
        f"Expect-Sha {_ps_quote(name)} {_ps_quote(_sha256_hex(files[name]))}"
        for name in sorted(files)
    )


def compose_payload(inputs: CollectorInputs) -> str:
    """Deterministic launcher body: identical inputs must yield identical bytes."""
    rules_line = ""
    if inputs.rules_env and inputs.rules_env.get("SECAUDIT_RULES"):
        tokens = inputs.rules_env["SECAUDIT_RULES"]
        if inputs.os_kind == "linux":
            rules_line = f"export SECAUDIT_RULES={_sh_quote(tokens)}"
        else:
            rules_line = f"$env:SECAUDIT_RULES = {_ps_quote(tokens)}"
    if inputs.os_kind == "linux":
        return _linux_payload(inputs, rules_line)
    return _windows_payload(inputs, rules_line)


def _linux_payload(inputs: CollectorInputs, rules_line: str) -> str:
    version_id_json = str(inputs.version.id) if inputs.version is not None else "null"
    version_label = str(inputs.version.number) if inputs.version is not None else "all"
    script_calls = "\n".join(f"run_audit {_sh_quote(name)}" for name in inputs.script_files)
    # Plain template: script names can contain braces, so they are not f-string fields.
    body = """set -u
export LC_ALL=C

# Profile scripts are unpacked next to this launcher, under ./scripts.
ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
SCRIPTS="$ROOT/scripts"
WORK="$(mktemp -d /tmp/secaudit-collector.XXXXXX)" || exit 1
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/out"
: > "$WORK/out/manifest"
IDX=0

file_sha() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    sha256 -q "$1"
  fi
}

expect_sha() {
  rel="$1"
  want="$2"
  path="$SCRIPTS/$rel"
  [ -f "$path" ] || { echo "Missing script: $rel" >&2; exit 1; }
  got=$(file_sha "$path")
  [ "$got" = "$want" ] || { echo "Script hash mismatch: $rel" >&2; exit 1; }
}

__CHECKS__
__ENV__

run_audit() {
  IDX=$((IDX + 1))
  script="$1"
  echo "[$(hostname)] running $script"
  if command -v bash >/dev/null 2>&1; then
    ( cd "$SCRIPTS" && bash "./$script" ) > "$WORK/out/$IDX.out" 2>&1 || true
  else
    ( cd "$SCRIPTS" && sh "./$script" ) > "$WORK/out/$IDX.out" 2>&1 || true
  fi
  printf '%s|%s\\n' "$IDX" "$script" >> "$WORK/out/manifest"
}

# --- compliance scripts for this profile ---
__CALLS__

json_escape() {
  sed -e 's/\\\\/\\\\\\\\/g' -e 's/"/\\\\"/g' -e 's/\\t/\\\\t/g' | awk 'NR>1 {printf "\\\\n"} {printf "%s", $0}'
}
RAW="$WORK/all.raw"
: > "$RAW"
while IFS='|' read -r IDX SF; do
  [ -f "$WORK/out/$IDX.out" ] || continue
  cat "$WORK/out/$IDX.out" >> "$RAW"
done < "$WORK/out/manifest"
RESULTS_SHA=$(file_sha "$RAW")
ENROLLMENT_ID=$(sed -n 's/^SECAUDIT_ENROLLMENT_ID=//p' "$0")
KEYFILE="$ROOT/.secaudit-collector.ed25519"
if [ ! -f "$KEYFILE" ]; then
  openssl genpkey -algorithm ed25519 -out "$KEYFILE" >/dev/null 2>&1 || {
    echo "openssl >= 1.1.1 with ed25519 is required to sign results" >&2
    exit 1
  }
  chmod 600 "$KEYFILE" 2>/dev/null || true
fi
PUB_B64=$(openssl pkey -in "$KEYFILE" -pubout -outform DER 2>/dev/null | base64 | tr -d '
')
printf '%s' "$RESULTS_SHA" > "$WORK/results.sha"
SIG_B64=$(openssl pkeyutl -sign -inkey "$KEYFILE" -rawin -in "$WORK/results.sha" 2>/dev/null | base64 | tr -d '
')
[ -n "$SIG_B64" ] || { echo "Result signing failed (openssl ed25519)" >&2; exit 1; }
HOSTNAME_J=$(hostname | json_escape)
OSDETAILS_J=$(uname -sr | json_escape)
COLLECTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
PAYLOAD_SHA=$(sed -n 's/^SECAUDIT_PAYLOAD_SHA256=//p' "$0")
SIGNATURE=$(sed -n 's/^SECAUDIT_SIGNATURE=//p' "$0")

{
  printf '{"schema":"secaudit-bundle/1",'
  printf '"profile_id":__PROFILE_ID__,'
  printf '"version_id":__VERSION_ID__,'
  printf '"profile_version":"__VERSION_LABEL__",'
  printf '"os":"linux",'
  printf '"hostname":"%s",' "$HOSTNAME_J"
  printf '"os_details":"%s",' "$OSDETAILS_J"
  printf '"collected_at":"%s",' "$COLLECTED_AT"
  printf '"results_sha256":"%s",' "$RESULTS_SHA"
  printf '"collector_payload_sha256":"%s",' "$PAYLOAD_SHA"
  printf '"collector_signature":"%s",' "$SIGNATURE"
  printf '"enrollment_id":"%s",' "$ENROLLMENT_ID"
  printf '"signature_kind":"ed25519",'
  printf '"collector_public_key":"%s",' "$PUB_B64"
  printf '"results_signature":"%s",' "$SIG_B64"
  printf '"script_outputs":['
  FIRST=1
  while IFS='|' read -r IDX SF; do
    [ -f "$WORK/out/$IDX.out" ] || continue
    SF_J=$(printf '%s' "$SF" | json_escape)
    OUT_J=$(json_escape < "$WORK/out/$IDX.out")
    # Line joining drops one trailing newline; put it back so the hash matches the JSON.
    if [ -s "$WORK/out/$IDX.out" ]; then
      marker=$(tail -c 1 "$WORK/out/$IDX.out" | od -An -t u1 | tr -d ' ')
      if [ "$marker" = "10" ]; then
        OUT_J="${OUT_J}\\n"
      fi
    fi
    [ $FIRST -eq 1 ] || printf ','
    FIRST=0
    printf '{"script_file":"%s","output":"%s"}' "$SF_J" "$OUT_J"
  done < "$WORK/out/manifest"
  printf ']}'
} > "$WORK/bundle.json"

# shortcut: a tar without -z still has gzip on this pipe.
OUT="$PWD/secaudit-results-__PROFILE_ID__.tar.gz"
tar -cf - -C "$WORK" bundle.json | gzip > "$OUT"
echo "Results archive written: $OUT"
"""
    return (
        body.replace("__CHECKS__", _expect_lines_sh(_compliance_files(inputs)))
        .replace("__ENV__", rules_line)
        .replace("__CALLS__", script_calls)
        .replace("__PROFILE_ID__", str(inputs.profile.id))
        .replace("__VERSION_ID__", version_id_json)
        .replace("__VERSION_LABEL__", version_label)
    )


def _windows_payload(inputs: CollectorInputs, rules_line: str) -> str:
    version_id_json = str(inputs.version.id) if inputs.version is not None else "null"
    version_label = str(inputs.version.number) if inputs.version is not None else "all"
    script_list = "\n".join(_ps_quote(name) for name in inputs.script_files)
    body = r"""$ErrorActionPreference = 'Stop'
# Profile scripts are unpacked next to this launcher, under .\scripts.
$root = Split-Path -Parent $PSCommandPath
$scriptsRoot = Join-Path $root 'scripts'

function File-Sha([string]$path) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $bytes = [IO.File]::ReadAllBytes($path)
  return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLower()
}

function Expect-Sha([string]$rel, [string]$want) {
  $path = Join-Path $scriptsRoot ($rel -replace '/', [IO.Path]::DirectorySeparatorChar)
  if (-not (Test-Path -LiteralPath $path)) { throw "Missing script: $rel" }
  $got = File-Sha $path
  if ($got -ne $want) { throw "Script hash mismatch: $rel" }
}

function Json-Escape([string]$value) {
  if ($null -eq $value) { return '' }
  return $value.Replace('\','\\').Replace('"','\"').Replace("`r",'\r').Replace("`n",'\n').Replace("`t",'\t')
}

__CHECKS__
__ENV__

$scriptFiles = @(
__SCRIPT_LIST__
)
$out = @()
$raw = ''
Push-Location $scriptsRoot
try {
  foreach ($rel in $scriptFiles) {
    $path = Join-Path $scriptsRoot ($rel -replace '/', [IO.Path]::DirectorySeparatorChar)
    Write-Output "[$env:COMPUTERNAME] running $rel"
    $captured = (& $path 2>&1 | Out-String)
    $out += [pscustomobject]@{ script_file = $rel; output = $captured }
    $raw += $captured
  }
} finally {
  Pop-Location
}

$sha = [System.Security.Cryptography.SHA256]::Create()
$rawBytes = [Text.Encoding]::UTF8.GetBytes($raw)
$resultsSha = ([BitConverter]::ToString($sha.ComputeHash($rawBytes))).Replace('-', '').ToLower()
$payloadSha = (Select-String -Path $PSCommandPath -Pattern 'SECAUDIT_PAYLOAD_SHA256=(.+)').Matches[0].Groups[1].Value.Trim()
$signature = (Select-String -Path $PSCommandPath -Pattern 'SECAUDIT_SIGNATURE=(.+)').Matches[0].Groups[1].Value.Trim()
$osDetails = ''
try {
  $osInfo = Get-CimInstance Win32_OperatingSystem | Select-Object -First 1
  $osDetails = [string]$osInfo.Caption + ' ' + [string]$osInfo.Version
} catch {
  $osDetails = ''
}
$collected = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
$enrollmentId = (Select-String -Path $PSCommandPath -Pattern 'SECAUDIT_ENROLLMENT_ID=(.+)').Matches[0].Groups[1].Value.Trim()
$token = (Select-String -Path $PSCommandPath -Pattern "SECAUDIT_COLLECTOR_TOKEN='(.+)'").Matches[0].Groups[1].Value.Trim()
$hmac = New-Object System.Security.Cryptography.HMACSHA256 (,[Text.Encoding]::UTF8.GetBytes($token))
$resultsSignature = [Convert]::ToBase64String($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($resultsSha)))
$hmac.Dispose()
$parts = New-Object System.Collections.Generic.List[string]
foreach ($item in @($out)) {
  $sf = Json-Escape $item.script_file
  $text = Json-Escape $item.output
  $parts.Add('{"script_file":"' + $sf + '","output":"' + $text + '"}')
}
$outputsJson = '[' + ($parts -join ',') + ']'
$hostnameJson = Json-Escape $env:COMPUTERNAME
$osJson = Json-Escape $osDetails
$json = '{"schema":"secaudit-bundle/1","profile_id":__PROFILE_ID__,"version_id":__VERSION_ID__,"profile_version":"__VERSION_LABEL__","os":"windows","hostname":"' + $hostnameJson + '","os_details":"' + $osJson + '","collected_at":"' + $collected + '","results_sha256":"' + $resultsSha + '","collector_payload_sha256":"' + $payloadSha + '","collector_signature":"' + $signature + '","enrollment_id":"' + $enrollmentId + '","signature_kind":"hmac-token","results_signature":"' + $resultsSignature + '","script_outputs":' + $outputsJson + '}'
$work = Join-Path $env:TEMP ("secaudit-results-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$jsonPath = Join-Path $work 'bundle.json'
[IO.File]::WriteAllText($jsonPath, $json)
$zipPath = Join-Path (Get-Location) 'secaudit-results-__PROFILE_ID__.zip'
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
Compress-Archive -Path $jsonPath -DestinationPath $zipPath
Remove-Item -Recurse -Force $work
Write-Output "Results archive written: $zipPath"
"""
    return (
        body.replace("__CHECKS__", _expect_lines_ps(_compliance_files(inputs)))
        .replace("__ENV__", rules_line)
        .replace("__SCRIPT_LIST__", script_list)
        .replace("__PROFILE_ID__", str(inputs.profile.id))
        .replace("__VERSION_ID__", version_id_json)
        .replace("__VERSION_LABEL__", version_label)
    )


async def build_collector(
    db: AsyncSession,
    profile_id: int,
    os_kind: str,
    *,
    version_id: int | None = None,
    actor: AuthUser | None = None,
) -> tuple[str, bytes, dict]:
    """Load inputs, register the download, pack the signed launcher and the profile scripts."""
    inputs = await gather_collector_inputs(db, profile_id, os_kind, version_id=version_id)
    enrollment = CollectorEnrollment(
        token=secrets.token_urlsafe(32),
        created_by=actor.username if actor is not None else None,
        expires_at=datetime.now(UTC) + timedelta(days=settings.collector_enrollment_ttl_days),
    )
    db.add(enrollment)
    await db.flush()
    filename, content, meta = build_collector_content(
        inputs,
        enrollment_id=enrollment.id,
        enrollment_token=enrollment.token,
    )
    meta["enrollment_id"] = enrollment.id
    return filename, content, meta


def build_collector_content(
    inputs: CollectorInputs,
    *,
    enrollment_id: int | None = None,
    enrollment_token: str | None = None,
) -> tuple[str, bytes, dict]:
    """Sign the launcher body and pack it with the profile scripts."""
    body = compose_payload(inputs)
    payload_sha = _sha256_hex(body.encode("utf-8"))
    key = load_or_create_private_key(settings.evidence_signing_key_path)
    signature = signature_b64(key.sign(payload_sha.encode("utf-8")))

    meta = {
        "schema": BUNDLE_SCHEMA,
        "profile_id": inputs.profile.id,
        "version_id": inputs.version.id if inputs.version is not None else None,
        "profile_version": str(inputs.version.number) if inputs.version is not None else None,
        "os": inputs.os_kind,
        "payload_sha256": payload_sha,
        "signature": signature,
    }
    meta_json = json.dumps(meta).replace("'", "\\u0027")
    if inputs.os_kind == "windows":
        filename = f"secaudit-collector-{inputs.profile.id}-windows.zip"
        launcher_name = "run.ps1"
        header = (
            f"# SecAudit offline collector v1 - profile '{inputs.profile.profile_name}' "
            f"(id {inputs.profile.id}), version {version_label_or(inputs.version)}, os: windows\n"
            "# Unpack this archive on the isolated host and run .\\run.ps1 in that folder.\n"
            "# It runs the profile compliance scripts and writes a results .zip to import.\n"
            f"# SECAUDIT_COLLECTOR_META='{meta_json}'\n"
            f"# SECAUDIT_PAYLOAD_SHA256={payload_sha}\n"
            f"# SECAUDIT_SIGNATURE={signature}\n"
        )
        if enrollment_id is not None:
            header += f"# SECAUDIT_ENROLLMENT_ID={enrollment_id}\n"
            if enrollment_token:
                header += f"# SECAUDIT_COLLECTOR_TOKEN='{enrollment_token}'\n"
    else:
        filename = f"secaudit-collector-{inputs.profile.id}-linux.tar.gz"
        launcher_name = "run.sh"
        header = (
            "#!/bin/sh\n"
            f"# SecAudit offline collector v1 - profile '{inputs.profile.profile_name}' "
            f"(id {inputs.profile.id}), version {version_label_or(inputs.version)}, os: linux\n"
            "# Unpack this archive on the isolated host and run ./run.sh in that folder.\n"
            "# It runs the profile compliance scripts and writes a results .tar.gz to import.\n"
            f"SECAUDIT_COLLECTOR_META='{meta_json}'\n"
            f"SECAUDIT_PAYLOAD_SHA256={payload_sha}\n"
            f"SECAUDIT_SIGNATURE={signature}\n"
        )
        if enrollment_id is not None:
            header += f"SECAUDIT_ENROLLMENT_ID={enrollment_id}\n"
    blob = _pack_collector(inputs.os_kind, launcher_name, header + body, _compliance_files(inputs))
    return filename, blob, meta


def _pack_collector(
    os_kind: str, launcher_name: str, launcher: str, files: dict[str, bytes]
) -> bytes:
    payload = launcher.encode("utf-8")
    packed = {f"scripts/{name}": data for name, data in files.items()}
    if os_kind == "windows":
        packed[launcher_name] = payload
        return _zip_tree(packed)
    modes = {name: 0o644 for name in packed}
    packed[launcher_name] = payload
    modes[launcher_name] = 0o755
    return _tar_gz_tree(packed, modes)


def _tar_gz_tree(files: dict[str, bytes], modes: dict[str, int]) -> bytes:
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w") as archive:
        for name in sorted(files):
            data = files[name]
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            info.mode = modes.get(name, 0o644)
            archive.addfile(info, io.BytesIO(data))
    gzip_buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=gzip_buffer, mode="wb", mtime=0) as gz:
        gz.write(tar_buffer.getvalue())
    return gzip_buffer.getvalue()


def _zip_tree(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, files[name])
    return buffer.getvalue()


def version_label_or(version: ProfileVersion | None) -> str:
    return str(version.number) if version is not None else "all"


async def import_bundle(
    db: AsyncSession,
    profile_id: int,
    data: bytes,
    user: AuthUser,
    *,
    confirm_new_host: bool = False,
) -> dict:
    if len(data) > MAX_BUNDLE_BYTES:
        raise HTTPException(status_code=413, detail="Bundle is too large")
    data = _unwrap_results_archive(data)
    if len(data) > MAX_BUNDLE_BYTES:
        raise HTTPException(status_code=413, detail="Bundle is too large")
    try:
        bundle = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid bundle: {exc}") from exc
    if not isinstance(bundle, dict) or bundle.get("schema") != BUNDLE_SCHEMA:
        raise HTTPException(status_code=400, detail="Unsupported bundle schema")
    missing = [
        key
        for key in (
            "profile_id",
            "os",
            "hostname",
            "collected_at",
            "results_sha256",
            "collector_payload_sha256",
            "collector_signature",
            "script_outputs",
        )
        if key not in bundle
    ]
    if missing:
        raise HTTPException(status_code=400, detail=f"Bundle is missing fields: {', '.join(missing)}")

    os_kind = bundle["os"]
    if os_kind not in OS_EXECUTION:
        raise HTTPException(status_code=400, detail="Bundle os must be 'linux' or 'windows'")

    payload_sha = str(bundle["collector_payload_sha256"])
    signature = base64.b64decode(str(bundle["collector_signature"]), validate=True)
    key = load_or_create_private_key(settings.evidence_signing_key_path)
    try:
        key.public_key().verify(signature, payload_sha.encode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=400, detail="Collector signature is invalid: it was not issued by this platform"
        ) from exc

    inputs = await gather_collector_inputs(
        db, profile_id, os_kind, version_id=bundle.get("version_id")
    )
    rebuilt_sha = _sha256_hex(compose_payload(inputs).encode("utf-8"))
    if rebuilt_sha != payload_sha:
        raise HTTPException(
            status_code=400,
            detail="Collector does not match the current profile version - download it again",
        )

    outputs = bundle["script_outputs"]
    if not isinstance(outputs, list):
        raise HTTPException(status_code=400, detail="Bundle script_outputs must be a list")
    raw = "".join(str(item.get("output") or "") for item in outputs)
    if _sha256_hex(raw.encode("utf-8")) != str(bundle["results_sha256"]):
        raise HTTPException(
            status_code=400, detail="Bundle hash mismatch: results do not match the recorded hash"
        )

    collected_at = _parse_collected_at(bundle.get("collected_at"))
    window = settings.collector_freshness_hours
    if window and window > 0 and datetime.now(UTC) - collected_at > timedelta(hours=window):
        raise HTTPException(
            status_code=400,
            detail=f"Bundle is stale: collected_at {collected_at.isoformat()} is older than {window}h"
        )

    results_sha = str(bundle["results_sha256"])
    enrollment_id_raw = bundle.get("enrollment_id")
    signature_kind = str(bundle.get("signature_kind") or "")
    results_signature = str(bundle.get("results_signature") or "")
    ingress = "collector_unverified"
    enrollment = None
    if enrollment_id_raw is not None:
        try:
            enrollment = await db.get(CollectorEnrollment, int(enrollment_id_raw))
        except (TypeError, ValueError):
            enrollment = None
        if enrollment is None:
            raise HTTPException(
                status_code=400, detail="Unknown collector enrollment - download the collector again"
            )
        if enrollment.expires_at is not None and enrollment.expires_at < datetime.now(UTC):
            raise HTTPException(
                status_code=400, detail="Collector enrollment has expired - download the collector again"
            )
        if signature_kind == "ed25519":
            pubkey_b64 = str(bundle.get("collector_public_key") or "")
            if not pubkey_b64 or not results_signature:
                raise HTTPException(status_code=400, detail="Bundle has no collector key signature")
            if enrollment.public_key is None:
                # First import pins the key the collector generated on the isolated host.
                enrollment.public_key = pubkey_b64
            elif pubkey_b64 != enrollment.public_key:
                raise HTTPException(
                    status_code=400,
                    detail="Collector key does not match this enrollment - results were not signed by this collector"
                )
            try:
                public_key = serialization.load_der_public_key(base64.b64decode(pubkey_b64, validate=True))
                public_key.verify(base64.b64decode(results_signature, validate=True), results_sha.encode("utf-8"))
            except Exception as exc:
                raise HTTPException(
                    status_code=400,
                    detail="Collector signature is invalid: results were not signed by this collector"
                ) from exc
            ingress = "collector_signed"
        elif signature_kind == "hmac-token":
            expected = hmac.new(
                enrollment.token.encode("utf-8"), results_sha.encode("utf-8"), hashlib.sha256
            ).digest()
            try:
                got = base64.b64decode(results_signature, validate=True)
            except Exception:
                got = b""
            if not hmac.compare_digest(got, expected):
                raise HTTPException(
                    status_code=400, detail="Collector token signature is invalid"
                )
            ingress = "collector_token"
        else:
            raise HTTPException(status_code=400, detail="Bundle signature kind is not supported")
        enrollment.last_used_at = datetime.now(UTC)

    bundle_key = f"{enrollment_id_raw or 'legacy'}:{results_sha}"
    replay = await db.execute(
        select(CollectorImport.id).where(CollectorImport.bundle_key == bundle_key).limit(1)
    )
    if replay.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=409, detail="This bundle was already imported: identical results were accepted earlier"
        )

    hostname = str(bundle["hostname"]).strip()
    if not hostname:
        raise HTTPException(status_code=400, detail="Bundle has no hostname")

    host, host_created = await _match_or_create_host(
        db, hostname, os_kind, user, confirm_new_host=confirm_new_host
    )
    job = await _find_or_create_import_job(db, inputs.profile, OS_EXECUTION[os_kind], user)
    package_dir = Path(inputs.profile.package_path) if inputs.profile.package_path else Path(settings.profiles_path)
    snapshot = profile_snapshot_from_profile(inputs.profile, inputs.version)
    snapshot["script_hashes"] = {
        name: _sha256_hex(path.read_bytes())
        for name in inputs.script_files
        for path in [package_dir / name]
        if path.is_file()
    }
    run = JobRun(
        job_id=job.id,
        status=JobStatus.RUNNING,
        check_mode=False,
        is_partial=False,
        subset_kind="collector",
        started_at=collected_at,
        profile_snapshot=snapshot,
        ingress=ingress,
    )
    db.add(run)
    await db.flush()
    db.add(
        CollectorImport(
            bundle_key=bundle_key,
            enrollment_id=enrollment.id if enrollment is not None else None,
            results_sha256=results_sha,
            job_run_id=run.id,
            imported_by=user.username,
        )
    )

    scripts = await _load_scripts(db, profile_id, OS_EXECUTION[os_kind])
    interpreter_rules: dict[str, list[dict]] = {}
    if scripts:
        rows = (
            await db.execute(
                select(InterpreterRule).where(
                    InterpreterRule.check_script_id.in_([s.id for s in scripts])
                )
            )
        ).scalars().all()
        by_script = {s.id: s.script_file for s in scripts}
        for rule in rows:
            interpreter_rules.setdefault(by_script.get(rule.check_script_id, ""), []).append(
                {
                    "tech_name": rule.tech_name,
                    "regex": rule.regex,
                    "extraction_type": rule.extraction_type,
                }
            )

    results: list[dict] = []
    for item in outputs:
        script_file = str(item.get("script_file") or "")
        output = str(item.get("output") or "")
        if not output.strip():
            continue
        parsed = apply_interpreter_rules(output, interpreter_rules.get(script_file, []))
        if not parsed:
            results.append(
                {
                    "rule_tech_name": "PARSE_ERROR",
                    "status": CheckStatus.ERROR,
                    "message": "No check results parsed from script output",
                    "raw_output": output[:RAW_OUTPUT_LIMIT],
                }
            )
            continue
        for entry in parsed:
            results.append(
                {
                    "rule_tech_name": str(entry["tech_name"]),
                    "status": entry["status"],
                    "message": entry.get("message"),
                    "raw_output": output[:RAW_OUTPUT_LIMIT],
                }
            )
    if not results:
        results.append(
            {
                "rule_tech_name": "PARSE_ERROR",
                "status": CheckStatus.ERROR,
                "message": "No check results produced by the collector",
            }
        )

    for item in results:
        stmt = (
            insert(CheckResult)
            .values(
                job_run_id=run.id,
                host_id=host.id,
                rule_tech_name=item["rule_tech_name"][:256],
                status=item["status"],
                message=item.get("message"),
                raw_output=item.get("raw_output"),
            )
            .on_conflict_do_update(
                constraint="uq_check_result_run_host_rule",
                set_={
                    "status": item["status"],
                    "message": item.get("message"),
                    "raw_output": item.get("raw_output"),
                },
            )
        )
        await db.execute(stmt)

    by_status = {status: 0 for status in CheckStatus}
    for item in results:
        by_status[item["status"]] += 1
    error_count = by_status[CheckStatus.ERROR]
    final_status = (
        JobStatus.FAILED if error_count > 0 or len(results) == 0 else JobStatus.COMPLETED
    )
    run.pass_count = by_status[CheckStatus.PASS]
    run.fail_count = by_status[CheckStatus.FAIL]
    run.skip_count = by_status[CheckStatus.SKIP]
    run.error_count = error_count
    run.check_count = len(results)
    run.status = final_status
    run.finished_at = datetime.now(UTC)
    await db.flush()

    return {
        "run_id": run.id,
        "job_id": job.id,
        "host_id": host.id,
        "host_created": host_created,
        "results_count": len(results),
        "status": final_status.value,
        "ingress": ingress,
    }


def _parse_collected_at(value: object) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        parsed = datetime.now(UTC)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


async def _match_or_create_host(
    db: AsyncSession,
    hostname: str,
    os_kind: str,
    user: AuthUser,
    *,
    confirm_new_host: bool = False,
) -> tuple[Host, bool]:
    host = (
        await db.execute(
            select(Host).where(func.lower(Host.hostname) == hostname.lower()).limit(1)
        )
    ).scalar_one_or_none()
    if host is not None:
        return host, False
    if not confirm_new_host:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Host '{hostname}' is not in the inventory."
                " Confirm host creation to import this bundle."
            ),
        )
    host = Host(
        name=hostname,
        hostname=hostname,
        os_type=os_kind,
        is_active=True,
        # One-off host born from an offline bundle: outside scheduled targeting.
        is_ephemeral=True,
    )
    db.add(host)
    await db.flush()
    return host, True


async def _find_or_create_import_job(
    db: AsyncSession, profile: Profile, execution: ExecutionType, user: AuthUser
) -> Job:
    name = f"Offline import — {profile.profile_name}"
    job = (
        await db.execute(
            select(Job)
            .where(
                Job.name == name,
                Job.profile_id == profile.id,
                Job.execution_type == execution,
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if job is not None:
        return job
    job = Job(
        name=name,
        profile_id=profile.id,
        execution_type=execution,
        is_active=True,
        is_scheduled=False,
        owner_sub=user.sub,
    )
    db.add(job)
    await db.flush()
    return job


async def _load_scripts(db: AsyncSession, profile_id: int, execution: ExecutionType):
    scripts = list(
        (
            await db.execute(
                select(CheckScript).where(
                    CheckScript.profile_id == profile_id,
                    CheckScript.script_kind == ScriptKind.AUDIT,
                )
            )
        ).scalars().all()
    )
    filtered = [s for s in scripts if s.execution_type == execution]
    if filtered:
        scripts = filtered
    return select_active_scripts(scripts)


def _deterministic_package_files(package_dir: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for path in sorted(package_dir.rglob("*")):
        if path.is_file():
            files[path.relative_to(package_dir).as_posix()] = path.read_bytes()
    return files


def _unwrap_results_archive(data: bytes) -> bytes:
    """Results upload is a zip or gzip tar with bundle.json, or the JSON itself."""
    if len(data) >= 2 and data[:2] == b"PK":
        return _read_bundle_zip(data)
    if len(data) >= 2 and data[:2] == b"\x1f\x8b":
        return _read_bundle_tar_gz(data)
    return data


def _bundle_member(names: list[str]) -> str:
    """Return the archive's own name for bundle.json. Reading it does not extract to disk."""
    found: list[tuple[str, str]] = []
    for name in names:
        cleaned = name.replace("\\", "/")
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        cleaned = cleaned.lstrip("/")
        if not cleaned or cleaned.endswith("/"):
            continue
        parts = [part for part in cleaned.split("/") if part not in ("", ".")]
        if ".." in parts:
            raise HTTPException(status_code=400, detail="Invalid results archive")
        if parts[-1] == "bundle.json":
            found.append(("/".join(parts), name))
    if not found:
        raise HTTPException(status_code=400, detail="Results archive has no bundle.json")
    for cleaned, original in found:
        if "/" not in cleaned:
            return original
    return found[0][1]


def _read_bundle_zip(data: bytes) -> bytes:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            name = _bundle_member(archive.namelist())
            info = archive.getinfo(name)
            if info.file_size > MAX_BUNDLE_BYTES:
                raise HTTPException(status_code=413, detail="Bundle is too large")
            return archive.read(name)
    except HTTPException:
        raise
    except zipfile.BadZipFile as exc:
        raise HTTPException(status_code=400, detail="Invalid results archive") from exc


def _read_bundle_tar_gz(data: bytes) -> bytes:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            raw = gz.read(MAX_BUNDLE_BYTES + 1)
        if len(raw) > MAX_BUNDLE_BYTES:
            raise HTTPException(status_code=413, detail="Bundle is too large")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            names = [member.name for member in archive.getmembers() if member.isfile()]
            name = _bundle_member(names)
            member = archive.extractfile(name)
            if member is None:
                raise HTTPException(status_code=400, detail="Results archive has no bundle.json")
            payload = member.read(MAX_BUNDLE_BYTES + 1)
    except HTTPException:
        raise
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise HTTPException(status_code=400, detail="Invalid results archive") from exc
    if len(payload) > MAX_BUNDLE_BYTES:
        raise HTTPException(status_code=413, detail="Bundle is too large")
    return payload
