from __future__ import annotations

from collections.abc import Iterator

import pytest
from starlette.testclient import TestClient

from ahp_kit.receiver import create_app
from support import RECEIVER, TOKENS, make_config


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def config(tmp_path):
    return make_config(tmp_path)


@pytest.fixture
def client(config) -> Iterator[TestClient]:
    with TestClient(create_app(config), base_url=RECEIVER) as test_client:
        yield test_client


@pytest.fixture
def state(client):
    """Read the test-only inspection endpoint as a given credential."""

    def read(cred: str = "alpha-a", thread: str | None = None) -> dict:
        params = {"thread_id": thread} if thread is not None else {}
        response = client.get(
            "/_ahp-test/state", params=params, headers={"Authorization": f"Bearer {TOKENS[cred]}"}
        )
        assert response.status_code == 200
        return response.json()

    return read
