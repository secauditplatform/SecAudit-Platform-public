"""Bounded UploadFile readers shared by profile and package import routes."""

from __future__ import annotations

from fastapi import HTTPException, UploadFile

# Profile/script/SCAP uploads: enough for large XCCDF trees, not unbounded RAM.
DEFAULT_UPLOAD_MAX_BYTES = 50 * 1024 * 1024
_CHUNK = 64 * 1024


async def read_upload_limited(
    upload: UploadFile,
    *,
    max_bytes: int = DEFAULT_UPLOAD_MAX_BYTES,
) -> bytes:
    """Read an upload in chunks and reject bodies larger than ``max_bytes``."""
    chunks: list[bytes] = []
    total = 0
    while True:
        piece = await upload.read(_CHUNK)
        if not piece:
            break
        total += len(piece)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds maximum size of {max_bytes} bytes",
            )
        chunks.append(piece)
    return b"".join(chunks)
