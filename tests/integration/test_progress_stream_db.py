"""Exercise the actual ASGI streaming response and cookie middleware over loopback."""
import json
import socket
import time
from threading import Thread

import requests
import uvicorn

from app import main
from app.repositories.operations import register_operation
from app.services import operation_progress
from tests.integration.test_rbac_matrix_db import _create_user, _login


def test_live_progress_stream_sends_a_change_before_disconnect(test_db):
    _create_user("stream.viewer", "viewer")
    client = _login("stream.viewer")
    operation_progress._snapshot.invalidate()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(main.app, lifespan="off", access_log=False, log_level="error"))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.02)
            assert server.started
            address = f"http://127.0.0.1:{port}/api/operations/events/progress"
            with requests.Session() as browser:
                browser.trust_env = False
                browser.cookies.update(dict(client.cookies))
                with browser.get(address, stream=True, timeout=8) as stream:
                    assert stream.status_code == 200
                    events = (json.loads(line[6:]) for line in stream.iter_lines(chunk_size=1, decode_unicode=True) if line.startswith("data: "))
                    assert next(events)["active"] == 0
                    register_operation("local", kind="asset_card_bulk_refresh", source_id="local",
                                       status="running", progress_percent=37)
                    update = next(events)
                    assert update["active"] == 1 and update["progress"] == 37
                    assert set(update) == {"active", "progress", "revision"}
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()
