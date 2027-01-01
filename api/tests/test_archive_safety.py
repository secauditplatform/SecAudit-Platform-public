"""Archive extraction safety regressions."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from app.services.interpreter import materialize_uploaded_package


def test_tar_symlink_escape_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "outside"
    target.mkdir()
    marker = target / "pwned.txt"
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        link = tarfile.TarInfo("escape")
        link.type = tarfile.SYMTYPE
        link.linkname = str(target)
        archive.addfile(link)
        data = b"secaudit"
        info = tarfile.TarInfo("escape/pwned.txt")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))

    with pytest.raises(ValueError, match="links are not allowed"):
        materialize_uploaded_package([("pkg.tar", payload.getvalue())])

    assert not marker.exists()


def test_tar_hardlink_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "outside.txt"
    target.write_text("secret", encoding="utf-8")
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        link = tarfile.TarInfo("hardlink")
        link.type = tarfile.LNKTYPE
        link.linkname = str(target)
        archive.addfile(link)

    with pytest.raises(ValueError, match="links are not allowed"):
        materialize_uploaded_package([("pkg.tar", payload.getvalue())])


def test_tar_normal_file_is_extracted() -> None:
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w") as archive:
        data = b"package-content"
        info = tarfile.TarInfo("payload.txt")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))

    path, temp = materialize_uploaded_package([("pkg.tar", payload.getvalue())])
    try:
        assert (path / "payload.txt").read_bytes() == b"package-content"
    finally:
        temp.cleanup()
