import anyio
import pytest

from action1_mcp.cache import SnapshotCache


@pytest.mark.anyio
async def test_owned_snapshots_share_loads_until_expiry() -> None:
    now = 0.0
    loads = 0

    def clock() -> float:
        return now

    async def load() -> str:
        nonlocal loads
        loads += 1
        await anyio.sleep(0)
        return f"value-{loads}"

    cache = SnapshotCache(load, 10, clock=clock)
    other = SnapshotCache(load, 10, clock=clock)
    results: list[str] = []

    async def read() -> None:
        results.append(await cache.get())

    async with anyio.create_task_group() as group:
        group.start_soon(read)
        group.start_soon(read)
    assert results == ["value-1", "value-1"]
    assert await other.get() == "value-2"
    assert await cache.get() == "value-1"
    now = 10.0
    assert await cache.get() == "value-3"


@pytest.mark.anyio
async def test_cache_does_not_store_failed_load() -> None:
    attempts = 0

    async def load() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("load failed")
        return "loaded"

    cache = SnapshotCache(load, 10, clock=lambda: 0)
    with pytest.raises(RuntimeError, match="load failed"):
        await cache.get()

    assert await cache.get() == "loaded"
    assert attempts == 2
