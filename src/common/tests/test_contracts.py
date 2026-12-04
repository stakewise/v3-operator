from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

import pytest
from eth_abi import abi as eth_abi
from hexbytes import HexBytes
from web3 import AsyncWeb3, Web3
from web3.types import BlockNumber, Wei

from src.common.app_state import AppState
from src.common.contracts import KeeperContract, VaultContract
from src.common.typings import HarvestParams, RewardVoteInfo, Singleton

VAULT_ADDRESS = Web3.to_checksum_address('0x' + '11' * 20)
KEEPER_ADDRESS = Web3.to_checksum_address('0x' + '22' * 20)
REWARDS_UPDATE = RewardVoteInfo(rewards_root=b'\x01' * 32, ipfs_hash='QmTest')
LATEST_BLOCK = BlockNumber(999)


@pytest.fixture(autouse=True)
def reset_app_state() -> Iterator[None]:
    Singleton._instances.pop(AppState, None)  # pylint: disable=protected-access
    yield
    Singleton._instances.pop(AppState, None)  # pylint: disable=protected-access


class TestGetQueuedExitAssets:
    async def test_without_harvest_params(self):
        vault = _vault_contract()
        exit_queue_data = eth_abi.encode(
            ['uint128', 'uint128', 'uint128', 'uint128', 'uint256'], [10, 1, 2, 3, 4]
        )
        response = [exit_queue_data, (25).to_bytes(32, 'big'), (100).to_bytes(32, 'big')]

        with mock.patch.object(vault.contract.functions, 'multicall') as multicall_mock:
            multicall_mock.return_value.call = mock.AsyncMock(return_value=response)
            result = await vault.get_queued_exit_assets(None, BlockNumber(123))

        assert result == Wei(2)  # 10 * 25 // 100
        multicall_mock.return_value.call.assert_awaited_once_with(block_identifier=BlockNumber(123))
        assert len(multicall_mock.call_args.args[0]) == 3

    async def test_with_harvest_params(self):
        vault = _vault_contract()
        harvest_params = HarvestParams(
            rewards_root=HexBytes(b'\x00' * 32),
            reward=Wei(0),
            unlocked_mev_reward=Wei(0),
            proof=[],
        )
        exit_queue_data = eth_abi.encode(
            ['uint128', 'uint128', 'uint128', 'uint128', 'uint256'], [10, 1, 2, 3, 4]
        )
        response = [b'', exit_queue_data, (25).to_bytes(32, 'big'), (100).to_bytes(32, 'big')]

        with mock.patch.object(vault.contract.functions, 'multicall') as multicall_mock:
            multicall_mock.return_value.call = mock.AsyncMock(return_value=response)
            result = await vault.get_queued_exit_assets(harvest_params, BlockNumber(123))

        assert result == Wei(2)  # 10 * 25 // 100
        assert len(multicall_mock.call_args.args[0]) == 4

    async def test_zero_total_shares(self):
        vault = _vault_contract()
        exit_queue_data = eth_abi.encode(
            ['uint128', 'uint128', 'uint128', 'uint128', 'uint256'], [10, 1, 2, 3, 4]
        )
        response = [exit_queue_data, (0).to_bytes(32, 'big'), (0).to_bytes(32, 'big')]

        with mock.patch.object(vault.contract.functions, 'multicall') as multicall_mock:
            multicall_mock.return_value.call = mock.AsyncMock(return_value=response)
            result = await vault.get_queued_exit_assets(None, BlockNumber(123))

        assert result == Wei(0)


class TestGetRewardsNonce:
    async def test_reads_nonce_at_block(self):
        keeper = _keeper_contract()

        with mock.patch.object(keeper.contract.functions, 'rewardsNonce') as nonce_mock:
            nonce_mock.return_value.call = mock.AsyncMock(return_value=7)
            result = await keeper.get_rewards_nonce(BlockNumber(100))

        assert result == 7
        nonce_mock.return_value.call.assert_awaited_once_with(block_identifier=BlockNumber(100))


class TestGetLastRewardsUpdate:
    async def test_same_nonce_scans_once(self):
        keeper = _keeper_contract()

        with _patch_keeper(keeper, nonces=[5, 5], scan_results=[REWARDS_UPDATE]) as mocks:
            first = await keeper.get_last_rewards_update(BlockNumber(100))
            second = await keeper.get_last_rewards_update(BlockNumber(101))

        assert first == REWARDS_UPDATE
        assert second == REWARDS_UPDATE
        mocks.scan.assert_awaited_once_with(BlockNumber(100))

    async def test_changed_nonce_rescans(self):
        keeper = _keeper_contract()
        new_update = RewardVoteInfo(rewards_root=b'\x02' * 32, ipfs_hash='QmNew')

        with _patch_keeper(keeper, nonces=[5, 6], scan_results=[REWARDS_UPDATE, new_update]) as m:
            first = await keeper.get_last_rewards_update(BlockNumber(100))
            second = await keeper.get_last_rewards_update(BlockNumber(200))

        assert first == REWARDS_UPDATE
        assert second == new_update
        assert m.scan.await_count == 2

    async def test_none_is_not_cached(self):
        keeper = _keeper_contract()

        # Nonzero nonce with no scan result: the event is outside the scan window.
        with _patch_keeper(keeper, nonces=[5, 5], scan_results=[None, None]) as mocks:
            first = await keeper.get_last_rewards_update(BlockNumber(100))
            second = await keeper.get_last_rewards_update(BlockNumber(100))

        assert first is None
        assert second is None
        assert mocks.scan.await_count == 2
        assert not AppState().rewards_update_cache

    @pytest.mark.parametrize(
        ('block_number', 'expected_block', 'latest_fetches'),
        [(BlockNumber(100), BlockNumber(100), 0), (None, LATEST_BLOCK, 1)],
    )
    async def test_block_number_resolution(
        self,
        block_number: BlockNumber | None,
        expected_block: BlockNumber,
        latest_fetches: int,
    ):
        keeper = _keeper_contract()

        with _patch_keeper(keeper, nonces=[5], scan_results=[REWARDS_UPDATE]) as mocks:
            await keeper.get_last_rewards_update(block_number)

        assert mocks.get_block_number.await_count == latest_fetches
        mocks.nonce.assert_awaited_once_with(expected_block)
        mocks.scan.assert_awaited_once_with(expected_block)

    async def test_alternating_historical_and_latest_reads(self):
        keeper = _keeper_contract()
        historical_block = BlockNumber(100)
        latest_update = RewardVoteInfo(rewards_root=b'\x02' * 32, ipfs_hash='QmNew')

        with _patch_keeper(
            keeper, nonces=[6, 5, 6, 5], scan_results=[latest_update, REWARDS_UPDATE]
        ) as mocks:
            assert await keeper.get_last_rewards_update() == latest_update
            assert await keeper.get_last_rewards_update(historical_block) == REWARDS_UPDATE
            assert await keeper.get_last_rewards_update() == latest_update
            assert await keeper.get_last_rewards_update(historical_block) == REWARDS_UPDATE

        assert mocks.scan.await_count == 2

    async def test_keeps_last_two_nonces(self):
        keeper = _keeper_contract()
        updates = [
            RewardVoteInfo(rewards_root=bytes([index]) * 32, ipfs_hash=f'Qm{index}')
            for index in range(3)
        ]

        with _patch_keeper(keeper, nonces=[1, 2, 3], scan_results=updates):
            for _ in updates:
                await keeper.get_last_rewards_update(BlockNumber(100))

        assert AppState().rewards_update_cache == {2: updates[1], 3: updates[2]}


def _vault_contract() -> VaultContract:
    # A bare AsyncWeb3() avoids hitting the not-set-up ``execution_client`` singleton;
    # eth.contract() only builds a local contract object, no network call is made.
    return VaultContract(address=VAULT_ADDRESS, execution_client=AsyncWeb3())


def _keeper_contract() -> KeeperContract:
    return KeeperContract(address=KEEPER_ADDRESS, execution_client=AsyncWeb3())


@contextmanager
def _patch_keeper(
    keeper: KeeperContract, nonces: list[int], scan_results: list[RewardVoteInfo | None]
) -> Iterator[SimpleNamespace]:
    with (
        mock.patch.object(
            keeper, 'get_rewards_nonce', mock.AsyncMock(side_effect=nonces)
        ) as nonce_mock,
        mock.patch.object(
            keeper, '_scan_last_rewards_update', mock.AsyncMock(side_effect=scan_results)
        ) as scan_mock,
        mock.patch.object(
            keeper.execution_client.eth,
            'get_block_number',
            mock.AsyncMock(return_value=LATEST_BLOCK),
        ) as get_block_number_mock,
    ):
        yield SimpleNamespace(
            nonce=nonce_mock, scan=scan_mock, get_block_number=get_block_number_mock
        )
