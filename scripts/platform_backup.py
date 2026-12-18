"""Encrypted platform backup and restore for Windows and Linux Compose hosts.

The delivered archive is AES-256-GCM. PostgreSQL WAL on the Compose postgres
service (archive_timeout 300s) plus pg_basebackup is the point-in-time copy.
The evidence signing key is stored only inside that archive; the public half
is also written to <backup-root>/escrow so a lost profiles volume can still
be used to verify old packs.

Passphrase: environment variable SECAUDIT_BACKUP_PASSPHRASE (never an argument).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

MAGIC = b"SECAUDIT1"
SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KDF_ITERS = 200_000
EVIDENCE_IN_VOLUME = "reports/evidence_ed25519.pem"
TARGET_TIME_OK = __import__("re").compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}(:?[0-9]{2})?)?$"
)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def passphrase() -> str:
    value = os.environ.get("SECAUDIT_BACKUP_PASSPHRASE", "")
    if not value:
        raise SystemExit("Set SECAUDIT_BACKUP_PASSPHRASE (the backup passphrase, not SECRET_KEY).")
    return value


def run(args: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(args), flush=True)
    result = subprocess.run(args, text=True, capture_output=capture)
    if check and result.returncode != 0:
        raise SystemExit(f"command failed ({result.returncode}): {' '.join(args)}")
    return result


def volume_named(suffix: str) -> str:
    listed = subprocess.check_output(
        ["docker", "volume", "ls", "-q", "--filter", f"name={suffix}"], text=True
    )
    names = [line.strip() for line in listed.splitlines() if line.strip().endswith(suffix)]
    if not names:
        raise SystemExit(f"Docker volume *{suffix} not found. Is the stack up?")
    want = f"{repo_root().name.lower()}_{suffix}"
    for name in names:
        if name == want:
            return name
    return names[0]


def derive_key(phrase: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", phrase.encode("utf-8"), salt, KDF_ITERS, dklen=32)


def encrypt_file(src: Path, dst: Path, phrase: str) -> None:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    encryptor = Cipher(algorithms.AES(derive_key(phrase, salt)), modes.GCM(nonce)).encryptor()
    partial = dst.with_suffix(dst.suffix + ".partial")
    with src.open("rb") as fin, partial.open("wb") as fout:
        fout.write(MAGIC + salt + nonce)
        while True:
            chunk = fin.read(1024 * 1024)
            if not chunk:
                break
            fout.write(encryptor.update(chunk))
        fout.write(encryptor.finalize())
        fout.write(encryptor.tag)
    partial.replace(dst)


def decrypt_file(src: Path, dst: Path, phrase: str) -> None:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    size = src.stat().st_size
    header = len(MAGIC) + SALT_LEN + NONCE_LEN
    if size < header + TAG_LEN:
        raise SystemExit(f"{src} is too small to be an encrypted backup")
    with src.open("rb") as fin:
        magic = fin.read(len(MAGIC))
        if magic != MAGIC:
            raise SystemExit(f"{src} is not a SecAudit encrypted backup")
        salt = fin.read(SALT_LEN)
        nonce = fin.read(NONCE_LEN)
        fin.seek(size - TAG_LEN)
        tag = fin.read(TAG_LEN)
        decryptor = Cipher(
            algorithms.AES(derive_key(phrase, salt)), modes.GCM(nonce, tag)
        ).decryptor()
        partial = dst.with_suffix(dst.suffix + ".partial")
        fin.seek(header)
        remaining = size - header - TAG_LEN
        with partial.open("wb") as fout:
            while remaining:
                chunk = fin.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                fout.write(decryptor.update(chunk))
            fout.write(decryptor.finalize())
    partial.replace(dst)


def write_public_key(pem_path: Path, out: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(pem_path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"{pem_path} is not an Ed25519 private key")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def cmd_encrypt_dir(args: argparse.Namespace) -> None:
    src = Path(args.src)
    dst = Path(args.dst)
    if not src.is_dir():
        raise SystemExit(f"staging directory not found: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    tar_path = dst.parent / (dst.name + ".plain.tar")
    with tarfile.open(tar_path, "w") as bundle:
        for child in sorted(src.iterdir(), key=lambda path: path.name):
            bundle.add(child, arcname=child.name, recursive=True)
    pem = src / "evidence_ed25519.pem"
    if args.public_out and pem.is_file():
        write_public_key(pem, Path(args.public_out))
    encrypt_file(tar_path, dst, passphrase())
    tar_path.unlink()
    shutil.rmtree(src)
    if args.keep_days and args.keep_dir:
        prune_keep_dir(Path(args.keep_dir), args.keep_days, protect=dst)


def cmd_decrypt_dir(args: argparse.Namespace) -> None:
    src = Path(args.src)
    dst = Path(args.dst)
    dst.mkdir(parents=True, exist_ok=True)
    tar_path = dst / "bundle.tar"
    decrypt_file(src, tar_path, passphrase())
    with tarfile.open(tar_path, "r") as bundle:
        try:
            bundle.extractall(dst, filter="data")
        except TypeError:
            bundle.extractall(dst)
    tar_path.unlink()


def prune_keep_dir(directory: Path, keep_days: int, *, protect: Path | None) -> None:
    if keep_days <= 0 or not directory.is_dir():
        return
    cutoff = time.time() - keep_days * 86400
    protected = protect.resolve() if protect else None
    for child in directory.iterdir():
        if protected and child.resolve() == protected:
            continue
        if child.stat().st_mtime >= cutoff:
            continue
        if child.is_dir() and child.name.startswith("backup_"):
            shutil.rmtree(child)
        elif child.is_file() and (
            child.name.startswith("platform-") or child.name.startswith("evidence-")
        ):
            child.unlink()


def pg_ident(name: str, default: str) -> str:
    value = os.environ.get(name, default)
    if not value.isidentifier():
        raise SystemExit(f"{name} must be a plain identifier")
    return value


def dump_postgres(staging: Path) -> None:
    db = pg_ident("POSTGRES_DB", "secaudit")
    user = pg_ident("POSTGRES_USER", "secaudit")
    run(
        [
            "docker", "compose", "exec", "-T", "postgres",
            "pg_dump", "-U", user, "-d", db, "-Fc", "-f", "/tmp/secaudit.dump",
        ]
    )
    run(
        [
            "docker", "compose", "cp",
            "postgres:/tmp/secaudit.dump",
            str(staging / "postgres_secaudit.dump"),
        ]
    )
    run(["docker", "compose", "exec", "-T", "postgres", "rm", "-f", "/tmp/secaudit.dump"])


def base_backup(staging: Path) -> None:
    user = pg_ident("POSTGRES_USER", "secaudit")
    run(
        [
            "docker", "compose", "exec", "-T", "postgres", "sh", "-c",
            "rm -rf /tmp/pitr && mkdir -p /tmp/pitr && "
            f"pg_basebackup -U {user} -D /tmp/pitr -Ft -X fetch -z",
        ]
    )
    target = staging / "pitr"
    target.mkdir(parents=True, exist_ok=True)
    run(["docker", "compose", "cp", "postgres:/tmp/pitr/.", str(target)])
    run(["docker", "compose", "exec", "-T", "postgres", "rm", "-rf", "/tmp/pitr"])


def archive_wal(staging: Path) -> list[str]:
    volume = volume_named("postgres_wal")
    listed = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{volume}:/wal:ro", "alpine", "ls", "-1", "/wal"],
        text=True, capture_output=True, check=False,
    )
    names = [
        name for name in listed.stdout.splitlines()
        if name not in (".", "..") and name and all(ch in "0123456789ABCDEF." for ch in name)
    ]
    parent = staging.resolve()
    run(
        [
            "docker", "run", "--rm",
            "-v", f"{volume}:/wal:ro",
            "-v", f"{parent}:/backup",
            "alpine", "tar", "czf", "/backup/wal_archive.tar.gz", "-C", "/wal", ".",
        ]
    )
    return names


def prune_wal(names: list[str]) -> None:
    if not names:
        return
    volume = volume_named("postgres_wal")
    quoted = " ".join(f"/wal/{name}" for name in names)
    run(
        [
            "docker", "run", "--rm", "-v", f"{volume}:/wal", "alpine",
            "sh", "-c", f"rm -f {quoted}",
        ]
    )


def archive_profiles(staging: Path) -> str:
    volume = volume_named("profiles_data")
    parent = staging.resolve()
    run(
        [
            "docker", "run", "--rm",
            "-v", f"{volume}:/data:ro",
            "-v", f"{parent}:/backup",
            "alpine", "tar", "czf", "/backup/profiles_data.tar.gz", "-C", "/data", ".",
        ]
    )
    return volume


def copy_evidence(staging: Path, volume: str) -> bool:
    result = subprocess.run(
        [
            "docker", "run", "--rm", "-v", f"{volume}:/data:ro", "alpine",
            "cat", f"/data/{EVIDENCE_IN_VOLUME}",
        ],
        capture_output=True, check=False,
    )
    if result.returncode != 0 or not result.stdout:
        print("evidence signing key is not on the profiles volume yet; escrow skipped")
        return False
    (staging / "evidence_ed25519.pem").write_bytes(result.stdout)
    return True


def archive_source_profiles(staging: Path) -> None:
    source = repo_root() / "profiles"
    if not source.is_dir():
        print("./profiles is missing; source archive skipped")
        return
    with tarfile.open(staging / "profiles_source.tar.gz", "w:gz") as bundle:
        for child in source.iterdir():
            bundle.add(child, arcname=child.name)


def alembic_current() -> str:
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "api", "alembic", "current"],
        text=True, capture_output=True, check=False,
    )
    text = (result.stdout or result.stderr or "").strip()
    return text or "unknown"


def encrypt_staging(dest: Path, staging: Path) -> None:
    run(
        [
            "docker", "compose", "run", "--rm", "--no-deps", "--user", "0",
            "--entrypoint", "python",
            "-e", "SECAUDIT_BACKUP_PASSPHRASE",
            "-v", f"{dest.resolve()}:/backup",
            "api",
            "/opt/secaudit/platform_backup.py", "encrypt-dir",
            "--src", "/backup/staging",
            "--dst", "/backup/platform.enc",
            "--public-out", "/backup/evidence_ed25519.pub.pem",
        ]
    )


def copy_escrow(dest: Path, backup_root: Path) -> None:
    public = dest / "evidence_ed25519.pub.pem"
    if not public.is_file():
        return
    escrow = backup_root / "escrow"
    escrow.mkdir(parents=True, exist_ok=True)
    shutil.copy2(public, escrow / "evidence_ed25519.pub.pem")


def write_manifest(dest: Path, *, volume: str, evidence: bool, pitr: bool, source: bool, alembic: str) -> None:
    stamp = dest.name[7:] if dest.name.startswith("backup_") else dest.name
    lines = [
        f"backup_timestamp={stamp}",
        "postgres_db=secaudit",
        f"profiles_volume={volume}",
        "profiles_scope=imported packages for linux, windows, unix, and network",
        f"alembic_current={alembic}",
        "encrypted=platform.enc",
        "cipher=aes-256-gcm",
        "kdf=pbkdf2-sha256",
        f"kdf_iters={KDF_ITERS}",
        f"evidence_private_key={'inside platform.enc' if evidence else 'absent'}",
        f"evidence_public_key={'evidence_ed25519.pub.pem' if (dest / 'evidence_ed25519.pub.pem').is_file() else 'absent'}",
        f"pitr={'pg_basebackup+wal' if pitr else 'off'}",
        f"include_profiles_source={str(source).lower()}",
        "secrets=.env and SECRET_KEY are not in this archive",
    ]
    (dest / "manifest.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def cmd_backup(args: argparse.Namespace) -> None:
    os.chdir(repo_root())
    passphrase()
    backup_root = Path(args.backup_root)
    if not backup_root.is_absolute():
        backup_root = repo_root() / backup_root
    dest = backup_root / time.strftime("backup_%Y%m%d_%H%M%S")
    staging = dest / "staging"
    staging.mkdir(parents=True)
    stopped = False
    wal_names: list[str] = []
    evidence = False
    volume = ""
    alembic = alembic_current()
    try:
        if args.stop_writers:
            print("Stopping api worker beat...")
            run(["docker", "compose", "stop", "api", "worker", "beat"])
            stopped = True
        print("PostgreSQL pg_dump...")
        dump_postgres(staging)
        if not args.no_pitr:
            print("pg_basebackup + WAL archive...")
            base_backup(staging)
            wal_names = archive_wal(staging)
        print("profiles_data (linux, windows, unix, network packages)...")
        volume = archive_profiles(staging)
        evidence = copy_evidence(staging, volume)
        if args.include_profiles_source:
            archive_source_profiles(staging)
        print("Encrypting...")
        encrypt_staging(dest, staging)
        if not args.no_pitr:
            prune_wal(wal_names)
        write_manifest(
            dest, volume=volume, evidence=evidence, pitr=not args.no_pitr,
            source=args.include_profiles_source, alembic=alembic,
        )
        copy_escrow(dest, backup_root)
        prune_keep_dir(backup_root, args.keep_days, protect=dest)
    finally:
        if stopped:
            print("Starting api worker beat...")
            run(["docker", "compose", "start", "api", "worker", "beat"], check=False)
    archive = dest / "platform.enc"
    print(f"Backup complete: {dest}")
    print(f"Encrypted archive: {archive} ({archive.stat().st_size} bytes)")
    print(f"Public evidence key escrow: {backup_root / 'escrow' / 'evidence_ed25519.pub.pem'}")
    print("Keep SECAUDIT_BACKUP_PASSPHRASE and .env / SECRET_KEY outside this directory.")


def confirm(force: bool) -> None:
    if force:
        return
    if not sys.stdin.isatty():
        raise SystemExit("Refusing to restore without a TTY. Pass --force after reading the runbook.")
    answer = input("This overwrites PostgreSQL and/or profiles_data. Type RESTORE to continue: ")
    if answer.strip() != "RESTORE":
        raise SystemExit("Aborted.")


def decrypt_backup(backup_dir: Path) -> Path:
    encrypted = backup_dir / "platform.enc"
    legacy = backup_dir / "postgres_secaudit.dump"
    if encrypted.is_file():
        plain = backup_dir / ".plain"
        if plain.exists():
            shutil.rmtree(plain)
        plain.mkdir()
        run(
            [
                "docker", "compose", "run", "--rm", "--no-deps", "--user", "0",
                "--entrypoint", "python",
                "-e", "SECAUDIT_BACKUP_PASSPHRASE",
                "-v", f"{backup_dir.resolve()}:/backup",
                "api",
                "/opt/secaudit/platform_backup.py", "decrypt-dir",
                "--src", "/backup/platform.enc",
                "--dst", "/backup/.plain",
            ]
        )
        return plain
    if legacy.is_file():
        print("Legacy unencrypted backup; restoring plaintext files")
        return backup_dir
    raise SystemExit(f"No platform.enc or postgres_secaudit.dump in {backup_dir}")


def restore_postgres(plain: Path) -> None:
    dump = plain / "postgres_secaudit.dump"
    if not dump.is_file():
        raise SystemExit(f"Missing {dump}")
    user = pg_ident("POSTGRES_USER", "secaudit")
    db = pg_ident("POSTGRES_DB", "secaudit")
    run(["docker", "compose", "cp", str(dump), "postgres:/tmp/restore.dump"])
    result = run(
        [
            "docker", "compose", "exec", "-T", "postgres",
            "pg_restore", "-U", user, "-d", db,
            "--clean", "--if-exists", "--no-owner", f"--role={user}", "-v", "/tmp/restore.dump",
        ],
        check=False,
    )
    if result.returncode != 0:
        print(f"pg_restore exited {result.returncode}; warnings on a second restore are common")
    run(["docker", "compose", "exec", "-T", "postgres", "rm", "-f", "/tmp/restore.dump"])


def restore_profiles(plain: Path) -> None:
    archive = plain / "profiles_data.tar.gz"
    if not archive.is_file():
        raise SystemExit(f"Missing {archive}")
    volume = volume_named("profiles_data")
    parent = plain.resolve()
    run(
        [
            "docker", "run", "--rm",
            "-v", f"{volume}:/data",
            "-v", f"{parent}:/backup:ro",
            "alpine", "sh", "-c",
            "rm -rf /data/* /data/.[!.]* 2>/dev/null; tar xzf /backup/profiles_data.tar.gz -C /data",
        ]
    )
    pem = plain / "evidence_ed25519.pem"
    if pem.is_file():
        # Escrow wins over whatever the tar contained, so a partial profiles restore still gets the key.
        run(
            [
                "docker", "run", "--rm",
                "-v", f"{volume}:/data",
                "-v", f"{parent}:/backup:ro",
                "alpine", "sh", "-c",
                "mkdir -p /data/reports && cp /backup/evidence_ed25519.pem /data/reports/evidence_ed25519.pem && chmod 600 /data/reports/evidence_ed25519.pem",
            ]
        )


def postgres_uid() -> str:
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "postgres", "id", "-u"],
        text=True, capture_output=True, check=False,
    )
    uid = (result.stdout or "").strip()
    return uid if uid.isdigit() else "70"


def restore_pitr(plain: Path, target_time: str) -> None:
    base = next(plain.glob("pitr/base.tar*"), None)
    if base is None:
        raise SystemExit("PITR restore needs pitr/base.tar.gz in the backup")
    if target_time and not TARGET_TIME_OK.match(target_time):
        raise SystemExit("Refuse --target-time: expected YYYY-MM-DD HH:MM:SS with an optional offset")
    uid = postgres_uid()
    data = volume_named("postgres_data")
    wal = volume_named("postgres_wal")
    pg_wal = next(plain.glob("pitr/pg_wal.tar*"), None)
    target_line = f"recovery_target_time = '{target_time}'\n" if target_time else ""
    (plain / "recovery.append").write_bytes(
        (
            "restore_command = 'cp /var/lib/postgresql/wal_archive/%f %p'\n"
            "recovery_target_action = 'promote'\n"
            + target_line
        ).encode()
    )
    lines = [
        "set -eu",
        "find /data -mindepth 1 -maxdepth 1 -exec rm -rf {} +",
        f"tar xzf /backup/pitr/{base.name} -C /data",
        "mkdir -p /data/pg_wal",
    ]
    if pg_wal is not None:
        lines.append(f"tar xzf /backup/pitr/{pg_wal.name} -C /data/pg_wal")
    lines.append("touch /data/recovery.signal")
    lines.append("cat /backup/recovery.append >> /data/postgresql.auto.conf")
    lines.append(f"chown -R {uid}:{uid} /data")
    if (plain / "wal_archive.tar.gz").is_file():
        lines.append("find /wal -mindepth 1 -maxdepth 1 -exec rm -rf {} +")
        lines.append("tar xzf /backup/wal_archive.tar.gz -C /wal")
        lines.append(f"chown -R {uid}:{uid} /wal")
    script = plain / "pitr-restore.sh"
    script.write_bytes(("\n".join(lines) + "\n").encode())
    run(["docker", "compose", "stop", "postgres"])
    run(
        [
            "docker", "run", "--rm",
            "-v", f"{data}:/data",
            "-v", f"{wal}:/wal",
            "-v", f"{plain.resolve()}:/backup:ro",
            "alpine", "sh", "/backup/pitr-restore.sh",
        ]
    )


def cmd_restore(args: argparse.Namespace) -> None:
    os.chdir(repo_root())
    backup_dir = Path(args.backup_dir)
    if not backup_dir.is_absolute():
        backup_dir = repo_root() / backup_dir
    if not backup_dir.is_dir():
        raise SystemExit(f"Backup directory not found: {backup_dir}")
    if args.pitr and args.skip_postgres:
        raise SystemExit("--pitr restores the PostgreSQL data directory; do not combine it with --skip-postgres")
    if (backup_dir / "platform.enc").is_file():
        passphrase()
    confirm(args.force)
    plain = decrypt_backup(backup_dir)
    ephemeral = plain != backup_dir
    try:
        print("Stopping api worker beat frontend...")
        run(["docker", "compose", "stop", "api", "worker", "beat", "frontend"])
        if args.pitr:
            print("Point-in-time restore of the PostgreSQL data directory...")
            restore_pitr(plain, args.target_time)
        elif not args.skip_postgres:
            print("Logical PostgreSQL restore...")
            run(["docker", "compose", "up", "-d", "postgres"])
            restore_postgres(plain)
        if not args.skip_profiles:
            print("Restoring profiles_data...")
            restore_profiles(plain)
        print("Migrations...")
        run(["docker", "compose", "run", "--rm", "migrate"])
        print("Starting the stack...")
        run(["docker", "compose", "up", "-d"])
    finally:
        if ephemeral and plain.exists():
            shutil.rmtree(plain, ignore_errors=True)
    print("Restore finished. Check docs/backup-restore-runbook.md section 5.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SecAudit platform backup and restore")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt-dir")
    enc.add_argument("--src", required=True)
    enc.add_argument("--dst", required=True)
    enc.add_argument("--public-out", default="")
    enc.add_argument("--keep-days", type=int, default=0)
    enc.add_argument("--keep-dir", default="")
    enc.set_defaults(func=cmd_encrypt_dir)

    dec = sub.add_parser("decrypt-dir")
    dec.add_argument("--src", required=True)
    dec.add_argument("--dst", required=True)
    dec.set_defaults(func=cmd_decrypt_dir)

    back = sub.add_parser("backup")
    back.add_argument("--backup-root", default="backups")
    back.add_argument("--stop-writers", action="store_true")
    back.add_argument("--include-profiles-source", action="store_true")
    back.add_argument("--no-pitr", action="store_true")
    back.add_argument("--keep-days", type=int, default=14)
    back.set_defaults(func=cmd_backup)

    restore = sub.add_parser("restore")
    restore.add_argument("--backup-dir", required=True)
    restore.add_argument("--skip-postgres", action="store_true")
    restore.add_argument("--skip-profiles", action="store_true")
    restore.add_argument("--force", action="store_true")
    restore.add_argument("--pitr", action="store_true")
    restore.add_argument("--target-time", default="")
    restore.set_defaults(func=cmd_restore)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
