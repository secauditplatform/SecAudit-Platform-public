import pytest

from app import relay


@pytest.mark.asyncio
async def test_run_host_ssh_requires_pinned_host_key():
    host = {
        "id": 2,
        "name": "bare",
        "os_type": "linux",
        "secret": "pw",
        "hostname": "h.example.test",
    }
    results, error = await relay._run_host_ssh(host, [], {}, None, None, False)
    assert results == []
    assert error is not None and "pinned" in error
