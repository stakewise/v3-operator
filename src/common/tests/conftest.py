from typing import Generator
from unittest import mock

import pytest


@pytest.fixture
def mocked_sleep() -> Generator[mock.AsyncMock, None, None]:
    with mock.patch('src.common.consensus.asyncio.sleep', new_callable=mock.AsyncMock) as sleep:
        yield sleep
