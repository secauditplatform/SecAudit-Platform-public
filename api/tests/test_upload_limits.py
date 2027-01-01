"""Bounded UploadFile reader."""

import io

import pytest
from fastapi import HTTPException
from starlette.datastructures import UploadFile

from app.services.upload_limits import read_upload_limited


@pytest.mark.asyncio
async def test_read_upload_limited_accepts_small_body():
    upload = UploadFile(file=io.BytesIO(b"abc"), filename="a.txt")
    assert await read_upload_limited(upload, max_bytes=10) == b"abc"


@pytest.mark.asyncio
async def test_read_upload_limited_rejects_oversize():
    upload = UploadFile(file=io.BytesIO(b"x" * 20), filename="big.bin")
    with pytest.raises(HTTPException) as exc:
        await read_upload_limited(upload, max_bytes=10)
    assert exc.value.status_code == 413
