import asyncio
from unittest.mock import AsyncMock, Mock

from app.services.operation_progress import progress_events


def test_stream_sends_only_numeric_hints_and_stops_on_revocation():
    async def consume():
        auth = AsyncMock(side_effect=[True, False])
        load = Mock(return_value={"revision": 2, "active": 3, "progress": 10, "card": "private-marker"})
        items = [item async for item in progress_events(auth, AsyncMock(return_value=False), load=load, interval=0)]
        assert items == [
            'event: progress\ndata: {"active": 3, "progress": 10, "revision": 2}\n\n',
            "event: revoked\ndata: {}\n\n",
        ]
        assert load.call_count == 5

    asyncio.run(consume())


def test_stream_releases_disconnected_browser_without_query():
    async def consume():
        load = Mock()
        stream = progress_events(AsyncMock(return_value=True), AsyncMock(return_value=True), load=load)
        assert not [item async for item in stream]
        load.assert_not_called()

    asyncio.run(consume())
