from typing import Iterator
from unittest import mock

import pytest
from eth_typing import BlockNumber
from sw_utils import ExecutionBehindConsensusError
from sw_utils.typings import ChainHead
from web3.types import Timestamp

from src.common.consensus import get_chain_finalized_head, wait_for_chain_finalized_head
from src.config.settings import settings

GLAMSTERDAM_EPOCH = 100
MODULE = 'src.common.consensus'


@pytest.fixture
def glamsterdam_epoch(fake_settings) -> Iterator[None]:
    with mock.patch.object(settings.network_config, 'GLAMSTERDAM_EPOCH', GLAMSTERDAM_EPOCH):
        yield


@pytest.mark.usefixtures('glamsterdam_epoch')
class TestGetChainFinalizedHead:
    async def test_pre_fork_execution_synced(self):
        chain_head = _chain_head(settings.network_config.GLAMSTERDAM_SLOT - 1)
        with (
            mock.patch(f'{MODULE}.sw_get_chain_finalized_head', return_value=chain_head),
            mock.patch(f'{MODULE}.execution_client', new=mock.MagicMock()) as execution_client,
        ):
            execution_client.eth.get_block_number = mock.AsyncMock(return_value=1000)
            assert await get_chain_finalized_head() == chain_head

    async def test_pre_fork_execution_behind(self):
        chain_head = _chain_head(settings.network_config.GLAMSTERDAM_SLOT - 1)
        with (
            mock.patch(f'{MODULE}.sw_get_chain_finalized_head', return_value=chain_head),
            mock.patch(f'{MODULE}.execution_client', new=mock.MagicMock()) as execution_client,
        ):
            execution_client.eth.get_block_number = mock.AsyncMock(return_value=999)
            with pytest.raises(ExecutionBehindConsensusError):
                await get_chain_finalized_head()

    async def test_post_fork_skips_block_number_check(self):
        """Post-fork sw-utils already resolves the block through the execution client."""
        chain_head = _chain_head(settings.network_config.GLAMSTERDAM_SLOT)
        with (
            mock.patch(f'{MODULE}.sw_get_chain_finalized_head', return_value=chain_head),
            mock.patch(f'{MODULE}.execution_client', new=mock.MagicMock()) as execution_client,
        ):
            execution_client.eth.get_block_number = mock.AsyncMock(return_value=0)
            assert await get_chain_finalized_head() == chain_head
            execution_client.eth.get_block_number.assert_not_called()


@pytest.mark.usefixtures('glamsterdam_epoch')
async def test_wait_for_chain_finalized_head_retries():
    chain_head = _chain_head(settings.network_config.GLAMSTERDAM_SLOT)
    get_head = mock.AsyncMock(side_effect=[ExecutionBehindConsensusError('behind'), chain_head])
    with (
        mock.patch(f'{MODULE}.get_chain_finalized_head', get_head),
        mock.patch(f'{MODULE}.asyncio.sleep') as sleep_mock,
    ):
        assert await wait_for_chain_finalized_head() == chain_head

    assert get_head.call_count == 2
    sleep_mock.assert_called_once()


def _chain_head(slot: int, block_number: int = 1000) -> ChainHead:
    return ChainHead(
        epoch=slot // 32,
        slot=slot,
        block_number=BlockNumber(block_number),
        consensus_ts=Timestamp(0),
    )
