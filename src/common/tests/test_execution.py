from typing import Generator
from unittest import mock

import pytest
from sw_utils import ExecutionBehindConsensusError

from src.common.clients import execution_client
from src.common.execution import (
    PAYLOAD_REVEAL_POLL_INTERVAL,
    wait_for_payload_expected_withdrawals,
)
from src.common.tests.factories import create_chain_head, create_withdrawal
from src.config.settings import settings

pytestmark = pytest.mark.usefixtures('fake_settings')


@pytest.fixture
def mocked_sw_payload_expected_withdrawals() -> Generator[mock.AsyncMock, None, None]:
    with mock.patch(
        'src.common.execution.sw_get_payload_expected_withdrawals', new_callable=mock.AsyncMock
    ) as sw_get_payload_expected_withdrawals:
        yield sw_get_payload_expected_withdrawals


@pytest.fixture
def mocked_sleep() -> Generator[mock.AsyncMock, None, None]:
    with mock.patch('src.common.execution.asyncio.sleep', new_callable=mock.AsyncMock) as sleep:
        yield sleep


async def test_wait_for_payload_expected_withdrawals(
    mocked_sw_payload_expected_withdrawals: mock.AsyncMock, mocked_sleep: mock.AsyncMock
):
    chain_head = create_chain_head()
    withdrawals = [create_withdrawal(validator_index=1, amount=5)]
    mocked_sw_payload_expected_withdrawals.return_value = withdrawals

    with _mocked_monotonic([0]):
        assert await wait_for_payload_expected_withdrawals(chain_head) == withdrawals

    mocked_sw_payload_expected_withdrawals.assert_awaited_once_with(
        execution_client=execution_client,
        chain_head=chain_head,
        network_config=settings.network_config,
    )
    mocked_sleep.assert_not_awaited()


async def test_wait_for_payload_expected_withdrawals_retries_while_execution_is_behind(
    mocked_sw_payload_expected_withdrawals: mock.AsyncMock, mocked_sleep: mock.AsyncMock
):
    withdrawals = [create_withdrawal(validator_index=1, amount=5)]
    mocked_sw_payload_expected_withdrawals.side_effect = [
        ExecutionBehindConsensusError('block is not available'),
        withdrawals,
    ]

    with _mocked_monotonic([0, 1]):
        assert await wait_for_payload_expected_withdrawals(create_chain_head()) == withdrawals

    assert mocked_sw_payload_expected_withdrawals.await_count == 2
    mocked_sleep.assert_awaited_once_with(PAYLOAD_REVEAL_POLL_INTERVAL)


@pytest.mark.parametrize(
    ('readings', 'fetches', 'sleeps'),
    [
        ([0, 1000], 1, 0),
        ([0, 1, 2, 1000], 3, 2),
    ],
)
async def test_wait_for_payload_expected_withdrawals_returns_none_at_deadline(
    readings: list[float],
    fetches: int,
    sleeps: int,
    mocked_sw_payload_expected_withdrawals: mock.AsyncMock,
    mocked_sleep: mock.AsyncMock,
):
    mocked_sw_payload_expected_withdrawals.side_effect = ExecutionBehindConsensusError(
        'block is not available'
    )

    with _mocked_monotonic(readings):
        assert await wait_for_payload_expected_withdrawals(create_chain_head()) is None

    assert mocked_sw_payload_expected_withdrawals.await_count == fetches
    assert mocked_sleep.await_count == sleeps


def _mocked_monotonic(readings: list[float]) -> mock._patch:
    return mock.patch(
        'src.common.execution.time', mock.Mock(monotonic=mock.Mock(side_effect=readings))
    )
