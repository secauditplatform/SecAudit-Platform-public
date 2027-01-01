"""Tests for package path confinement helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from secaudit_core.package_paths import assert_path_under_roots, resolve_under_package


def test_resolve_under_package_rejects_traversal(tmp_path: Path):
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "ok.xml").write_text("<x/>", encoding="utf-8")
    (tmp_path / "outside.xml").write_text("<y/>", encoding="utf-8")

    assert resolve_under_package(package, "ok.xml", require_file=True).name == "ok.xml"
    with pytest.raises(ValueError, match="inside package"):
        resolve_under_package(package, "../outside.xml")


def test_assert_path_under_roots(tmp_path: Path):
    root = tmp_path / "profiles"
    other = tmp_path / "other"
    root.mkdir()
    other.mkdir()
    allowed = root / "pkg"
    allowed.mkdir()

    assert assert_path_under_roots(allowed, root) == allowed.resolve()
    with pytest.raises(ValueError, match="allowlisted"):
        assert_path_under_roots(other / "pkg", root)
