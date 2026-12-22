import asyncio
from contextlib import contextmanager, nullcontext
from typing import Callable, Generator
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from eth_typing import BlockNumber, ChecksumAddress
from sw_utils.tests import faker
from web3 import Web3
from web3.types import Gwei, Wei

from src.meta_vault.typings import SubVaultRedemption
from src.redemptions.commands.process_redeemer import (
    MIN_CAPPED_REDEEM_ASSETS,
    WITHDRAWABLE_ASSETS_HAIRCUT_BPS,
    _build_meta_vault_redeem_order,
    _redeem_os_token_positions,
    _startup_check,
    process,
    redeem_positions,
)
from src.redemptions.os_token_converter import OsTokenConverter
from src.redemptions.tests.factories import make_async_gen, make_position, make_tree
from src.redemptions.typings import OsTokenPosition, VaultOsTokenPosition

MODULE = 'src.redemptions.commands.process_redeemer'

VAULT_1 = Web3.to_checksum_address('0x' + '11' * 20)
VAULT_2 = Web3.to_checksum_address('0x' + '22' * 20)
META_VAULT_1 = Web3.to_checksum_address('0x' + '55' * 20)
META_VAULT_2 = Web3.to_checksum_address('0x' + '66' * 20)
OWNER_1 = Web3.to_checksum_address('0x' + '33' * 20)
OWNER_2 = Web3.to_checksum_address('0x' + '44' * 20)

# More than any test position holds, so the queue is not the limiting factor.
QUEUED_SHARES = Wei(10**30)


class TestRedeemPositions:
    async def test_empty_positions(self) -> None:
        with _mock_redeem_positions() as mocks:
            await redeem_positions(
                tree=make_tree(),
                os_token_positions=[],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(),
                block_number=BlockNumber(100),
            )
        mocks['submit_mock'].assert_not_called()

    async def test_single_position_sufficient_assets(self) -> None:
        position = make_position(processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(1000)) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(),
                block_number=BlockNumber(100),
            )

        assert mocks['submit_mock'].await_count == 1
        assert _submitted_position(mocks).shares_to_redeem == Wei(500)

    async def test_single_position_insufficient_assets_partial_fill(self) -> None:
        position = make_position(processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(100)) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert mocks['submit_mock'].await_count == 1
        # Capped by withdrawable minus the haircut (floored)
        assert _submitted_position(mocks).shares_to_redeem == Wei(99)

    async def test_capped_position_haircut_absorbs_rate_growth(self) -> None:
        """Capped shares stay redeemable after the osToken rate grows, so the vault
        does not revert with InvalidReceivedAssets."""
        position = make_position(leaf_shares=10**21, processed_shares=0, shares_to_redeem=10**21)
        withdrawable = Wei(26 * 10**18)
        converter = make_converter(108 * 10**18, 100 * 10**18)

        with _mock_redeem_positions(
            withdrawable=withdrawable, updated_converter=converter
        ) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=converter,
                block_number=BlockNumber(100),
            )

        haircut_assets = Wei(withdrawable * (10_000 - WITHDRAWABLE_ASSETS_HAIRCUT_BPS) // 10_000)
        shares = _submitted_position(mocks).shares_to_redeem
        assert shares == converter.to_shares(haircut_assets)

        # The rate grew by 63 ppm (~1 day at 2.3% APR) before inclusion:
        # haircut shares stay within withdrawable assets, uncapped shares do not
        grown_converter = make_converter(108 * 10**18 + 6804 * 10**12, 100 * 10**18)
        assert grown_converter.to_assets(shares) <= withdrawable
        assert grown_converter.to_assets(converter.to_shares(withdrawable)) > withdrawable

    @pytest.mark.parametrize(
        'assets_to_redeem',
        [
            pytest.param(10**18, id='equal-to-withdrawable'),
            pytest.param(10**18 - 1, id='just-below-withdrawable'),
            pytest.param(10**18 - 10**14 + 1, id='just-above-haircut'),
        ],
    )
    async def test_position_within_haircut_of_withdrawable_capped(
        self, assets_to_redeem: int
    ) -> None:
        """A position worth less than the withdrawable assets, but more than withdrawable
        minus the haircut, is capped: redeemed in full it would leave no room for rate growth."""
        position = make_position(
            leaf_shares=assets_to_redeem, processed_shares=0, shares_to_redeem=assets_to_redeem
        )
        withdrawable = Wei(10**18)

        with _mock_redeem_positions(withdrawable=withdrawable) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        haircut_assets = withdrawable * (10_000 - WITHDRAWABLE_ASSETS_HAIRCUT_BPS) // 10_000
        assert _submitted_position(mocks).shares_to_redeem == Wei(haircut_assets)

    async def test_position_within_haircut_redeemed_in_full(self) -> None:
        """A position worth at most withdrawable minus the haircut is not capped."""
        withdrawable = Wei(10**18)
        shares = withdrawable * (10_000 - WITHDRAWABLE_ASSETS_HAIRCUT_BPS) // 10_000
        position = make_position(leaf_shares=shares, processed_shares=0, shares_to_redeem=shares)

        with _mock_redeem_positions(withdrawable=withdrawable) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert _submitted_position(mocks).shares_to_redeem == Wei(shares)

    async def test_capped_position_below_min_assets_skipped(self) -> None:
        """A capped redemption below MIN_CAPPED_REDEEM_ASSETS is dust left by the haircut."""
        position = make_position(leaf_shares=10**21, processed_shares=0, shares_to_redeem=10**21)
        withdrawable = Wei(MIN_CAPPED_REDEEM_ASSETS)

        with _mock_redeem_positions(
            withdrawable=withdrawable, min_capped_redeem_assets=MIN_CAPPED_REDEEM_ASSETS
        ) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['simulate_mock'].assert_not_called()
        mocks['submit_mock'].assert_not_called()

    async def test_capped_position_above_min_assets_redeemed(self) -> None:
        position = make_position(leaf_shares=10**21, processed_shares=0, shares_to_redeem=10**21)
        withdrawable = Wei(2 * MIN_CAPPED_REDEEM_ASSETS)

        with _mock_redeem_positions(
            withdrawable=withdrawable, min_capped_redeem_assets=MIN_CAPPED_REDEEM_ASSETS
        ) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert mocks['submit_mock'].await_count == 1
        haircut_assets = withdrawable * (10_000 - WITHDRAWABLE_ASSETS_HAIRCUT_BPS) // 10_000
        assert _submitted_position(mocks).shares_to_redeem == Wei(haircut_assets)

    async def test_uncapped_position_below_min_assets_redeemed_in_full(self) -> None:
        """The threshold applies only to capped redemptions."""
        shares = MIN_CAPPED_REDEEM_ASSETS // 10
        position = make_position(leaf_shares=shares, processed_shares=0, shares_to_redeem=shares)

        with _mock_redeem_positions(
            withdrawable=Wei(10**18), min_capped_redeem_assets=MIN_CAPPED_REDEEM_ASSETS
        ) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert mocks['submit_mock'].await_count == 1
        assert _submitted_position(mocks).shares_to_redeem == Wei(shares)

    async def test_single_position_zero_withdrawable_skipped(self) -> None:
        position = make_position(processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(0)) as mocks:
            await redeem_positions(
                tree=make_tree([position]),
                os_token_positions=[position],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['submit_mock'].assert_not_called()

    async def test_withdrawable_read_per_position(self) -> None:
        """Withdrawable is re-read at the latest block for every position, so it reflects
        the redemptions submitted for earlier positions."""
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, processed_shares=500)
        pos2 = make_position(vault=VAULT_1, owner=OWNER_2, processed_shares=0)

        # 700 before pos1 is redeemed, 200 after
        get_withdrawable = AsyncMock(side_effect=[Wei(700), Wei(200)])
        with _mock_redeem_positions(withdrawable=get_withdrawable) as mocks:
            await redeem_positions(
                tree=make_tree([pos1, pos2]),
                os_token_positions=[pos1, pos2],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert mocks['submit_mock'].await_count == 2
        assert get_withdrawable.await_count == 2
        for call in get_withdrawable.await_args_list:
            assert 'block_number' not in call.kwargs

        first_position = _submitted_position(mocks, 0)
        second_position = _submitted_position(mocks, 1)
        assert first_position.owner == OWNER_1 and first_position.shares_to_redeem == Wei(500)
        # Withdrawable after pos1 is 200, minus the haircut (floored)
        assert second_position.owner == OWNER_2 and second_position.shares_to_redeem == Wei(199)

    async def test_pre_capped_shares_to_redeem_submitted_not_unprocessed(self) -> None:
        """assign_shares_to_redeem_at_block may cap shares_to_redeem below unprocessed_shares.
        redeem_positions must submit the pre-capped value, not re-derive from unprocessed_shares."""
        # unprocessed_shares = 1000, but budget was exhausted mid-position
        pos = make_position(leaf_shares=1000, processed_shares=0, shares_to_redeem=400)

        with _mock_redeem_positions(withdrawable=Wei(10000)) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(),
                block_number=BlockNumber(100),
            )

        submitted = _submitted_position(mocks)
        assert submitted.shares_to_redeem == Wei(400)

    async def test_preserves_original_leaf_shares_in_call(self) -> None:
        pos = make_position(leaf_shares=1000, processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(10000)) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(),
                block_number=BlockNumber(100),
            )

        submitted = _submitted_position(mocks)
        assert submitted.leaf_shares == Wei(1000)
        assert submitted.shares_to_redeem == Wei(500)

    async def test_meta_vault_sufficient_withdrawable(self) -> None:
        """A meta vault with enough withdrawable assets does not redeem from sub vaults."""
        pos = make_position(processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(10000), is_meta_vault=True) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['redeem_sub_vaults_mock'].assert_not_called()
        assert mocks['submit_mock'].await_count == 1
        assert _submitted_position(mocks).shares_to_redeem == Wei(500)

    async def test_meta_vault_redeems_sub_vaults_when_short(self) -> None:
        """A meta vault short on withdrawable assets redeems from its sub vaults,
        then the position is redeemed against the refreshed withdrawable assets."""
        pos = make_position(vault=META_VAULT_1, processed_shares=500)
        get_withdrawable = AsyncMock(side_effect=[Wei(100), Wei(10000)])

        with _mock_redeem_positions(
            withdrawable=get_withdrawable,
            is_meta_vault=lambda vault: vault == META_VAULT_1,
            sub_vaults_redemptions={META_VAULT_1: [SubVaultRedemption(VAULT_1, Wei(400))]},
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['redeem_sub_vaults_mock'].assert_awaited_once_with(META_VAULT_1, Wei(500))
        mocks['wait_synced'].assert_awaited_once_with(BlockNumber(200))
        assert get_withdrawable.await_count == 2
        assert mocks['submit_mock'].await_count == 1
        assert _submitted_position(mocks).shares_to_redeem == Wei(500)

    async def test_meta_vault_sub_vaults_redemption_failure_caps_position(self) -> None:
        """A failed redeemSubVaultsAssets tx leaves the current withdrawable assets as the cap."""
        pos = make_position(vault=META_VAULT_1, processed_shares=500)
        get_withdrawable = AsyncMock(return_value=Wei(100))

        with _mock_redeem_positions(
            withdrawable=get_withdrawable,
            is_meta_vault=lambda vault: vault == META_VAULT_1,
            sub_vaults_redemptions={META_VAULT_1: [SubVaultRedemption(VAULT_1, Wei(400))]},
            redeem_sub_vaults_results=[None],
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['redeem_sub_vaults_mock'].assert_awaited_once()
        mocks['wait_synced'].assert_not_called()
        assert get_withdrawable.await_count == 1
        assert mocks['submit_mock'].await_count == 1
        assert _submitted_position(mocks).shares_to_redeem < Wei(100)

    async def test_meta_vault_sub_vaults_nothing_to_redeem_skips_tx(self) -> None:
        """redeemSubVaultsAssets does not revert when sub vaults are illiquid, it redeems 0.
        The no-op tx is skipped and the position is capped by current withdrawable assets."""
        pos = make_position(vault=META_VAULT_1, processed_shares=500)
        get_withdrawable = AsyncMock(return_value=Wei(100))

        with _mock_redeem_positions(
            withdrawable=get_withdrawable,
            is_meta_vault=lambda vault: vault == META_VAULT_1,
            sub_vaults_redemptions={META_VAULT_1: [SubVaultRedemption(VAULT_1, Wei(400))]},
            simulate_sub_vaults_results=[Wei(0)],
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['simulate_sub_vaults_mock'].assert_awaited_once_with(META_VAULT_1, Wei(500))
        mocks['redeem_sub_vaults_mock'].assert_not_called()
        mocks['wait_synced'].assert_not_called()
        assert get_withdrawable.await_count == 1
        assert _submitted_position(mocks).shares_to_redeem < Wei(100)

    async def test_nested_meta_vault_nothing_to_redeem_parent_still_redeemed(self) -> None:
        """A nested meta vault with nothing to redeem is skipped, its parent is still topped up."""
        pos = make_position(vault=META_VAULT_1, processed_shares=500)
        get_withdrawable = AsyncMock(side_effect=[Wei(100), Wei(10000)])

        with _mock_redeem_positions(
            withdrawable=get_withdrawable,
            is_meta_vault=lambda vault: vault in (META_VAULT_1, META_VAULT_2),
            sub_vaults_redemptions={
                META_VAULT_1: [SubVaultRedemption(META_VAULT_2, Wei(200))],
            },
            simulate_sub_vaults_results=[Wei(0), Wei(400)],
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert mocks['simulate_sub_vaults_mock'].await_args_list == [
            ((META_VAULT_2, Wei(200)),),
            ((META_VAULT_1, Wei(500)),),
        ]
        mocks['redeem_sub_vaults_mock'].assert_awaited_once_with(META_VAULT_1, Wei(500))
        mocks['wait_synced'].assert_awaited_once_with(BlockNumber(200))
        assert _submitted_position(mocks).shares_to_redeem == Wei(500)

    async def test_meta_vault_sub_vaults_simulation_revert_stops_redemption(self) -> None:
        """A reverting simulation stops the top-up without sending a tx."""
        pos = make_position(vault=META_VAULT_1, processed_shares=500)

        with _mock_redeem_positions(
            withdrawable=Wei(100),
            is_meta_vault=lambda vault: vault == META_VAULT_1,
            sub_vaults_redemptions={META_VAULT_1: [SubVaultRedemption(VAULT_1, Wei(400))]},
            simulate_sub_vaults_results=[None],
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['redeem_sub_vaults_mock'].assert_not_called()
        mocks['wait_synced'].assert_not_called()
        assert _submitted_position(mocks).shares_to_redeem < Wei(100)

    async def test_meta_vault_dry_run_skips_sub_vaults_redemption(self) -> None:
        pos = make_position(vault=META_VAULT_1, processed_shares=500)

        with _mock_redeem_positions(
            withdrawable=Wei(100),
            is_meta_vault=lambda vault: vault == META_VAULT_1,
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
                dry_run=True,
            )

        mocks['redeem_sub_vaults_mock'].assert_not_called()
        mocks['submit_mock'].assert_not_called()
        assert mocks['simulate_mock'].await_count == 1

    async def test_unharvested_vault_skipped(self) -> None:
        """A vault that requires a state update is skipped without redeeming."""
        pos = make_position(processed_shares=500)

        with _mock_redeem_positions(
            withdrawable=Wei(10000),
            state_update_required=True,
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['get_withdrawable'].assert_not_called()
        mocks['submit_mock'].assert_not_called()

    async def test_ltv_exceeded_position_skipped(self) -> None:
        """A position where loan > user_assets (LTV > 1) is skipped without redeeming."""
        pos = make_position(processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(10000), ltv_exceeded=True) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['submit_mock'].assert_not_called()
        mocks['get_withdrawable'].assert_not_called()

    async def test_submit_failure_skips_position(self) -> None:
        """A failed submission skips that position; subsequent positions are still attempted."""
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, processed_shares=500)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, processed_shares=500)

        with _mock_redeem_positions(
            withdrawable=Wei(10000),
            submit_results=[False, True],
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos1, pos2]),
                os_token_positions=[pos1, pos2],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        # The first position fails but the round continues to the second
        assert mocks['submit_mock'].await_count == 2

    async def test_zero_live_position_skipped_other_positions_unchanged(self) -> None:
        """A position whose owner has fully repaid or been liquidated since the allocation
        (minted_shares == 0) is skipped without redeeming. The pre-assigned shares_to_redeem
        of later positions are not changed by the skip."""
        pos1 = make_position(
            vault=VAULT_1,
            owner=OWNER_1,
            leaf_shares=1000,
            processed_shares=0,
            shares_to_redeem=1000,
        )
        pos2 = make_position(
            vault=VAULT_2, owner=OWNER_2, leaf_shares=1000, processed_shares=0, shares_to_redeem=500
        )

        with _mock_redeem_positions(
            withdrawable=Wei(10000), minted_shares=[Wei(0), Wei(1000)]
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos1, pos2]),
                os_token_positions=[pos1, pos2],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert mocks['submit_mock'].await_count == 1
        submitted = _submitted_position(mocks)
        assert submitted.owner == OWNER_2
        assert submitted.shares_to_redeem == Wei(500)

    async def test_illiquid_vault_leaves_queue_to_later_positions(self) -> None:
        """A position on a vault without withdrawable assets does not use up the queue,
        even when it could cover it alone."""
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=1000, processed_shares=0)

        with _mock_redeem_positions(
            withdrawable=AsyncMock(side_effect=[Wei(0), Wei(10000)])
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos1, pos2]),
                os_token_positions=[pos1, pos2],
                queued_shares=Wei(600),
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert mocks['submit_mock'].await_count == 1
        submitted = _submitted_position(mocks)
        assert submitted.owner == OWNER_2
        assert submitted.shares_to_redeem == Wei(600)

    async def test_capped_position_leaves_rest_of_queue_to_later_positions(self) -> None:
        """Only the redeemed part of a capped position counts towards the queue."""
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=1000, processed_shares=0)

        with _mock_redeem_positions(
            withdrawable=AsyncMock(side_effect=[Wei(100), Wei(10000)])
        ) as mocks:
            await redeem_positions(
                tree=make_tree([pos1, pos2]),
                os_token_positions=[pos1, pos2],
                queued_shares=Wei(600),
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        # Withdrawable of 100 minus the haircut (floored), then the rest of the queue
        assert _submitted_position(mocks, 0).shares_to_redeem == Wei(99)
        assert _submitted_position(mocks, 1).shares_to_redeem == Wei(501)

    @pytest.mark.parametrize('dry_run', [False, True])
    async def test_stops_once_queue_is_redeemed(self, dry_run: bool) -> None:
        positions = [
            make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=400, processed_shares=0),
            make_position(vault=VAULT_1, owner=OWNER_2, leaf_shares=400, processed_shares=0),
            make_position(vault=VAULT_2, owner=OWNER_1, leaf_shares=400, processed_shares=0),
        ]

        with _mock_redeem_positions(withdrawable=Wei(10000)) as mocks:
            await redeem_positions(
                tree=make_tree(positions),
                os_token_positions=positions,
                queued_shares=Wei(600),
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
                dry_run=dry_run,
            )

        simulated = [
            call.kwargs['position'].shares_to_redeem
            for call in mocks['simulate_mock'].await_args_list
        ]
        assert simulated == [Wei(400), Wei(200)]
        assert mocks['submit_mock'].await_count == (0 if dry_run else 2)

    async def test_failed_submission_leaves_queue_to_later_positions(self) -> None:
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=1000, processed_shares=0)

        with _mock_redeem_positions(withdrawable=Wei(10000), submit_results=[False, True]) as mocks:
            await redeem_positions(
                tree=make_tree([pos1, pos2]),
                os_token_positions=[pos1, pos2],
                queued_shares=Wei(600),
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert _submitted_position(mocks, 1).shares_to_redeem == Wei(600)

    async def test_only_reached_vaults_are_updated(self) -> None:
        """The first vault covers the queue, so the later vaults are never updated."""
        positions = [
            make_position(vault=vault, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
            for vault in (VAULT_1, VAULT_2, META_VAULT_1)
        ]

        with _mock_redeem_positions(withdrawable=Wei(10000)) as mocks:
            await redeem_positions(
                tree=make_tree(positions),
                os_token_positions=positions,
                queued_shares=Wei(600),
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['update_state_mock'].assert_awaited_once_with([VAULT_1])
        assert mocks['submit_mock'].await_count == 1

    async def test_vault_updated_once_for_several_positions(self) -> None:
        positions = [
            make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=400, processed_shares=0),
            make_position(vault=VAULT_1, owner=OWNER_2, leaf_shares=400, processed_shares=0),
            make_position(vault=VAULT_2, owner=OWNER_1, leaf_shares=400, processed_shares=0),
        ]

        with _mock_redeem_positions(withdrawable=Wei(10000)) as mocks:
            await redeem_positions(
                tree=make_tree(positions),
                os_token_positions=positions,
                queued_shares=Wei(1200),
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert [call.args[0] for call in mocks['update_state_mock'].await_args_list] == [
            [VAULT_1],
            [VAULT_2],
        ]
        assert mocks['submit_mock'].await_count == 3

    async def test_failed_update_skips_vault_and_redeems_from_next(self) -> None:
        """A vault that is still unharvested after a failed update is skipped for all its
        positions without aborting the round; the next vault takes the queue."""
        positions = [
            make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0),
            make_position(vault=VAULT_1, owner=OWNER_2, leaf_shares=1000, processed_shares=0),
            make_position(vault=VAULT_2, owner=OWNER_1, leaf_shares=1000, processed_shares=0),
        ]

        with _mock_redeem_positions(
            withdrawable=Wei(10000),
            state_update_required=lambda vault: vault == VAULT_1,
            update_side_effect=[False, True],
        ) as mocks:
            await redeem_positions(
                tree=make_tree(positions),
                os_token_positions=positions,
                queued_shares=Wei(600),
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert [call.args[0] for call in mocks['update_state_mock'].await_args_list] == [
            [VAULT_1],
            [VAULT_2],
        ]
        assert mocks['submit_mock'].await_count == 1
        submitted = _submitted_position(mocks)
        assert submitted.vault == VAULT_2
        assert submitted.shares_to_redeem == Wei(600)

    @pytest.mark.usefixtures('fake_settings')
    async def test_update_error_does_not_abort_round(self) -> None:
        """An exception from the vault update is logged; the still-unharvested vault is
        skipped and the next vault takes the queue."""
        positions = [
            make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0),
            make_position(vault=VAULT_2, owner=OWNER_1, leaf_shares=1000, processed_shares=0),
        ]

        with _mock_redeem_positions(
            withdrawable=Wei(10000),
            state_update_required=lambda vault: vault == VAULT_1,
            update_side_effect=[RuntimeError('rpc down'), True],
        ) as mocks:
            await redeem_positions(
                tree=make_tree(positions),
                os_token_positions=positions,
                queued_shares=Wei(600),
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        assert mocks['update_state_mock'].await_count == 2
        assert mocks['submit_mock'].await_count == 1
        submitted = _submitted_position(mocks)
        assert submitted.vault == VAULT_2
        assert submitted.shares_to_redeem == Wei(600)

    async def test_failed_update_without_required_update_still_redeems(self) -> None:
        """A vault one rewards update behind does not require a state update, so it is
        redeemed on its last harvested state even when the update failed."""
        pos = make_position(processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(10000), update_side_effect=[False]) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
            )

        mocks['update_state_mock'].assert_awaited_once_with([pos.vault])
        assert mocks['submit_mock'].await_count == 1
        assert _submitted_position(mocks).shares_to_redeem == Wei(500)

    async def test_dry_run_does_not_update_vaults(self) -> None:
        pos = make_position(processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(10000)) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(100, 100),
                block_number=BlockNumber(100),
                dry_run=True,
            )

        mocks['update_state_mock'].assert_not_awaited()
        mocks['create_converter_mock'].assert_not_awaited()
        assert mocks['simulate_mock'].await_count == 1

    async def test_block_number_and_converter_reread_after_update(self) -> None:
        pos = make_position(vault=VAULT_1, processed_shares=500)

        with _mock_redeem_positions(withdrawable=Wei(10000)) as mocks:
            await redeem_positions(
                tree=make_tree([pos]),
                os_token_positions=[pos],
                queued_shares=QUEUED_SHARES,
                converter=make_converter(110, 100),
                block_number=BlockNumber(100),
            )

        mocks['create_converter_mock'].assert_awaited_once_with(BlockNumber(150))
        assert mocks['get_vault_os_token_position'].await_args.args == (
            pos,
            mocks['create_converter_mock'].return_value,
            BlockNumber(150),
        )


# --- Async function tests (with mocks) ---


class TestBuildMetaVaultRedeemOrder:
    async def test_single_meta_vault(self) -> None:
        with _mock_redeem_positions(
            is_meta_vault=lambda vault: vault == META_VAULT_1,
            sub_vaults_redemptions={
                META_VAULT_1: [
                    SubVaultRedemption(VAULT_1, Wei(100)),
                    SubVaultRedemption(VAULT_2, Wei(200)),
                ]
            },
        ):
            order = await _build_meta_vault_redeem_order(META_VAULT_1, Wei(300))

        assert order == [SubVaultRedemption(META_VAULT_1, Wei(300))]

    async def test_nested_meta_vault_redeemed_first(self) -> None:
        with _mock_redeem_positions(
            is_meta_vault=lambda vault: vault in (META_VAULT_1, META_VAULT_2),
            sub_vaults_redemptions={
                META_VAULT_1: [
                    SubVaultRedemption(META_VAULT_2, Wei(200)),
                    SubVaultRedemption(VAULT_1, Wei(100)),
                ],
                META_VAULT_2: [SubVaultRedemption(VAULT_2, Wei(200))],
            },
        ):
            order = await _build_meta_vault_redeem_order(META_VAULT_1, Wei(300))

        assert order == [
            SubVaultRedemption(META_VAULT_2, Wei(200)),
            SubVaultRedemption(META_VAULT_1, Wei(300)),
        ]

    async def test_nested_meta_vault_with_zero_assets_skipped(self) -> None:
        with _mock_redeem_positions(
            is_meta_vault=lambda vault: vault in (META_VAULT_1, META_VAULT_2),
            sub_vaults_redemptions={
                META_VAULT_1: [
                    SubVaultRedemption(META_VAULT_2, Wei(0)),
                    SubVaultRedemption(VAULT_1, Wei(300)),
                ],
            },
        ):
            order = await _build_meta_vault_redeem_order(META_VAULT_1, Wei(300))

        assert order == [SubVaultRedemption(META_VAULT_1, Wei(300))]


class TestStartupCheck:
    async def test_authorized(self) -> None:
        wallet_address = faker.eth_address()
        mock_wallet = MagicMock()
        mock_wallet.account.address = wallet_address
        with (
            _mock_startup_checks(),
            patch(f'{MODULE}.os_token_redeemer_contract') as mock_redeemer,
            patch(f'{MODULE}.wallet', new=mock_wallet),
        ):
            mock_redeemer.positions_manager = AsyncMock(return_value=wallet_address)
            await _startup_check()

    async def test_unauthorized(self) -> None:
        mock_wallet = MagicMock()
        mock_wallet.account.address = faker.eth_address()
        with (
            _mock_startup_checks(),
            patch(f'{MODULE}.os_token_redeemer_contract') as mock_redeemer,
            patch(f'{MODULE}.wallet', new=mock_wallet),
        ):
            mock_redeemer.positions_manager = AsyncMock(return_value=faker.eth_address())
            with pytest.raises(RuntimeError, match='Position Manager role must be assigned'):
                await _startup_check()


# format_os_token_shares reads the network from the unpatched execution settings.
@pytest.mark.usefixtures('fake_settings')
class TestProcess:
    async def test_no_queued_shares(self) -> None:
        with _mock_process() as mocks:
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(0))
            await process(min_queued_assets=Gwei(1))

    async def test_below_threshold(self) -> None:
        with _mock_process() as mocks:
            # 500 wei queued shares, threshold is 1000 Gwei
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(500))
            await process(min_queued_assets=Gwei(1000))
            mocks['mock_redeem'].assert_not_called()

    async def test_gas_price_check_fails(self) -> None:
        """check_gas_price → False short-circuits before exit_queue or redemption work."""
        with (
            _mock_process() as mocks,
            patch(f'{MODULE}.check_gas_price', new=AsyncMock(return_value=False)),
        ):
            await process(min_queued_assets=Gwei(0))
        mocks['mock_redeemer'].queued_shares.assert_not_called()
        mocks['mock_redeem'].assert_not_called()

    async def test_zero_nonce_skipped(self) -> None:
        """nonce == 0 skips the round before any state mutation. Guards prev_nonce = nonce - 1."""
        with _mock_process() as mocks:
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(1000))
            mocks['mock_redeemer'].nonce = AsyncMock(return_value=0)
            await process(min_queued_assets=Gwei(0))
        mocks['mock_redeem'].assert_not_called()

    async def test_no_positions_from_ipfs(self) -> None:
        """Empty IPFS positions: skip redeem_positions."""
        with _mock_process(positions=[]) as mocks:
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(1000))
            mocks['mock_redeemer'].nonce = AsyncMock(return_value=5)
            await process(min_queued_assets=Gwei(0))
        mocks['mock_redeem'].assert_not_called()

    async def test_no_eligible_positions(self) -> None:
        """IPFS returns positions but assign_shares_to_redeem_at_block filters them all out."""
        pos = make_position(leaf_shares=1000)
        with (
            _mock_process(positions=[pos]) as mocks,
            patch(f'{MODULE}.assign_shares_to_redeem_at_block', new=AsyncMock(return_value=[])),
        ):
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(1000))
            mocks['mock_redeemer'].nonce = AsyncMock(return_value=5)
            await process(min_queued_assets=Gwei(0))
        mocks['mock_redeem'].assert_not_called()

    async def test_successful_redemption(self) -> None:
        positions = [make_position(leaf_shares=1000, processed_shares=500, shares_to_redeem=500)]

        with _mock_process(positions=positions) as mocks:
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(1000))
            mocks['mock_redeemer'].nonce = AsyncMock(return_value=5)

            await process(min_queued_assets=Gwei(0))

        mocks['mock_redeem'].assert_awaited_once()
        redeem_call = mocks['mock_redeem'].await_args
        # The merkle tree is built from the fetched nonce; leaves use nonce - 1
        assert redeem_call.kwargs['tree'].leaf_nonce == 4

    async def test_vault_state_not_updated_up_front(self) -> None:
        """Vault state is updated lazily by redeem_positions, not before it."""
        positions = [make_position(leaf_shares=1000, processed_shares=500, shares_to_redeem=500)]
        initial_converter = make_converter(110, 100)

        with _mock_process(positions=positions) as mocks:
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(1000))
            mocks['mock_redeemer'].nonce = AsyncMock(return_value=5)
            mocks['mock_create_converter'].side_effect = [initial_converter]

            await process(min_queued_assets=Gwei(0))

        mocks['mock_update_state'].assert_not_awaited()
        mocks['mock_create_converter'].assert_awaited_once()
        redeem_kwargs = mocks['mock_redeem'].await_args.kwargs
        assert redeem_kwargs['converter'] is initial_converter
        assert redeem_kwargs['block_number'] == BlockNumber(101)

    async def test_repaid_position_frees_budget_for_later_positions(self) -> None:
        """A position whose owner has repaid (live shares 0) takes no budget, so the
        whole queue is redeemed in one round by the later positions."""
        positions = [
            make_position(
                vault=VAULT_1, owner=OWNER_1, leaf_shares=30, processed_shares=0, index=0
            ),
            make_position(
                vault=VAULT_2, owner=OWNER_2, leaf_shares=50, processed_shares=0, index=1
            ),
            make_position(
                vault=VAULT_2, owner=OWNER_1, leaf_shares=50, processed_shares=0, index=2
            ),
        ]

        with _mock_process(
            positions=positions, mock_assign=False, live_shares=[0, 50, 50]
        ) as mocks:
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(100))
            mocks['mock_redeemer'].nonce = AsyncMock(return_value=5)

            await _redeem_os_token_positions(min_queued_assets=Gwei(0))

        assigned = mocks['mock_redeem'].await_args.kwargs['os_token_positions']
        assert [position.index for position in assigned] == [1, 2]
        assert [position.shares_to_redeem for position in assigned] == [Wei(50), Wei(50)]

    async def test_all_positions_passed_with_queue_as_limit(self) -> None:
        """Positions beyond the queue size are passed on in full, so the queue can be
        redeemed from them when the first ones are illiquid."""
        positions = [
            make_position(
                vault=VAULT_1, owner=OWNER_1, leaf_shares=100, processed_shares=0, index=0
            ),
            make_position(
                vault=VAULT_2, owner=OWNER_2, leaf_shares=100, processed_shares=40, index=1
            ),
        ]

        with _mock_process(positions=positions, mock_assign=False, live_shares=[100, 100]) as mocks:
            mocks['mock_redeemer'].queued_shares = AsyncMock(return_value=Wei(70))
            mocks['mock_redeemer'].nonce = AsyncMock(return_value=5)

            await _redeem_os_token_positions(min_queued_assets=Gwei(0))

        redeem_kwargs = mocks['mock_redeem'].await_args.kwargs
        assigned = redeem_kwargs['os_token_positions']
        assert [position.shares_to_redeem for position in assigned] == [Wei(100), Wei(60)]
        assert redeem_kwargs['queued_shares'] == Wei(70)


# --- Helpers ---


@contextmanager
def _mock_startup_checks() -> Generator[None, None, None]:
    """Patch the execution-node, network and wallet-balance checks run by _startup_check,
    leaving the Position Manager role check under test."""
    with (
        patch(f'{MODULE}.wait_for_execution_node', new=AsyncMock()),
        patch(f'{MODULE}.check_execution_nodes_network', new=AsyncMock()),
        patch(f'{MODULE}.check_wallet_balance', new=AsyncMock()),
    ):
        yield


@contextmanager
def _mock_redeem_positions(
    withdrawable: Wei | AsyncMock | None = None,
    is_meta_vault: bool | Callable[[ChecksumAddress], bool] = False,
    state_update_required: bool | Callable[[ChecksumAddress], bool] = False,
    update_side_effect: list[bool | Exception] | None = None,
    submit_results: list[bool] | None = None,
    ltv_exceeded: bool = False,
    minted_shares: Wei | list[Wei] | None = None,
    min_capped_redeem_assets: int = 1,
    sub_vaults_redemptions: dict[ChecksumAddress, list[SubVaultRedemption]] | None = None,
    redeem_sub_vaults_results: list[BlockNumber | None] | None = None,
    simulate_sub_vaults_results: list[Wei | None] | None = None,
    updated_converter: OsTokenConverter | None = None,
) -> Generator[dict[str, MagicMock], None, None]:
    """Mock setup for redeem_positions tests.

    ``withdrawable`` may be a constant Wei value (returned on every call) or an
    AsyncMock for fine-grained control (e.g. ``side_effect=[...]`` for sequenced returns).
    ``state_update_required`` drives VaultContract.is_state_update_required, which gates
    the unharvested-vault skip. ``submit_results`` controls per-call return values of
    tx_redeem_position; a ``False`` entry models a failed submission that should
    abort the round. Simulation always succeeds; each live position is simulated first.
    ``ltv_exceeded`` simulates a position where the user's minted osToken loan exceeds
    their vault assets (LTV > 1), causing the position to be skipped.
    ``minted_shares`` mocks the live vault.osTokenPositions(owner) value of the
    returned VaultOsTokenPosition; a constant applies to every call, a list is consumed in
    call order (one entry per position). Defaults to an effectively unbounded value so
    the unprocessed_shares cap is the only one exercised unless a test overrides it.
    ``min_capped_redeem_assets`` overrides MIN_CAPPED_REDEEM_ASSETS; it defaults to 1 wei so
    tests can use wei-sized amounts for capped positions while zero is still skipped.
    ``is_meta_vault`` is a constant or a predicate over the vault address.
    ``sub_vaults_redemptions`` maps a meta vault to its calculateSubVaultsRedemptions result.
    ``redeem_sub_vaults_results`` controls per-call receipt blocks of
    tx_redeem_sub_vaults_assets; ``None`` models a failed tx. Defaults to block 200.
    ``simulate_sub_vaults_results`` controls per-call results of
    simulate_redeem_sub_vaults_assets; ``None`` models a revert. Defaults to 1 wei redeemed.
    ``state_update_required`` may also be a predicate over the vault address.
    ``update_side_effect`` lists the per-call results of update_vaults_state, an ``Exception``
    entry being raised; it defaults to always succeeding.
    After a vault update the block number is read as 150 and the converter is
    ``updated_converter``, which defaults to a 1:1 converter.
    """
    is_state_update_required = (
        state_update_required
        if callable(state_update_required)
        else lambda _: state_update_required
    )
    update_state_mock = (
        AsyncMock(side_effect=update_side_effect)
        if update_side_effect is not None
        else AsyncMock(return_value=True)
    )
    block_number_future: asyncio.Future[BlockNumber] = asyncio.Future()
    block_number_future.set_result(BlockNumber(150))
    mock_client = MagicMock()
    mock_client.eth.block_number = block_number_future
    create_converter_mock = AsyncMock(return_value=updated_converter or make_converter(100, 100))

    if isinstance(withdrawable, AsyncMock):
        get_withdrawable = withdrawable
    else:
        get_withdrawable = AsyncMock(
            return_value=withdrawable if withdrawable is not None else Wei(0)
        )

    if submit_results is not None:
        submit_mock = AsyncMock(side_effect=submit_results)
    else:
        submit_mock = AsyncMock(return_value=True)

    simulate_mock = AsyncMock(return_value=True)

    if callable(is_meta_vault):
        is_meta_vault_mock = AsyncMock(side_effect=is_meta_vault)
    else:
        is_meta_vault_mock = AsyncMock(return_value=is_meta_vault)

    redemptions_map = sub_vaults_redemptions or {}
    get_sub_vaults_redemptions_mock = AsyncMock(
        side_effect=lambda vault, _assets: redemptions_map.get(vault, [])
    )
    if redeem_sub_vaults_results is not None:
        redeem_sub_vaults_mock = AsyncMock(side_effect=redeem_sub_vaults_results)
    else:
        redeem_sub_vaults_mock = AsyncMock(return_value=BlockNumber(200))
    if simulate_sub_vaults_results is not None:
        simulate_sub_vaults_mock = AsyncMock(side_effect=simulate_sub_vaults_results)
    else:
        simulate_sub_vaults_mock = AsyncMock(return_value=Wei(1))
    wait_synced = AsyncMock()

    def make_vault_contract(vault: ChecksumAddress) -> MagicMock:
        vault_contract = MagicMock()
        vault_contract.is_state_update_required = AsyncMock(
            return_value=is_state_update_required(vault)
        )
        return vault_contract

    ltv = 2.0 if ltv_exceeded else 0.5
    vault_address = faker.eth_address()
    if isinstance(minted_shares, list):
        get_vault_os_token_position_mock = AsyncMock(
            side_effect=[
                VaultOsTokenPosition(address=vault_address, minted_shares=shares, ltv=ltv)
                for shares in minted_shares
            ]
        )
    else:
        get_vault_os_token_position_mock = AsyncMock(
            return_value=VaultOsTokenPosition(
                address=vault_address,
                minted_shares=minted_shares if minted_shares is not None else Wei(10**30),
                ltv=ltv,
            )
        )

    with (
        patch(f'{MODULE}.update_vaults_state', new=update_state_mock),
        patch(f'{MODULE}.execution_client', new=mock_client),
        patch(f'{MODULE}.create_os_token_converter', new=create_converter_mock),
        patch(f'{MODULE}.get_withdrawable_assets', new=get_withdrawable),
        patch(f'{MODULE}.is_meta_vault', new=is_meta_vault_mock),
        patch(f'{MODULE}.get_sub_vaults_redemptions', new=get_sub_vaults_redemptions_mock),
        patch(f'{MODULE}.tx_redeem_sub_vaults_assets', new=redeem_sub_vaults_mock),
        patch(
            f'{MODULE}.simulate_redeem_sub_vaults_assets',
            new=simulate_sub_vaults_mock,
        ),
        patch(f'{MODULE}.wait_for_execution_endpoints_synced', new=wait_synced),
        patch(f'{MODULE}.VaultContract', side_effect=make_vault_contract),
        patch(
            f'{MODULE}.get_vault_os_token_position',
            new=get_vault_os_token_position_mock,
        ),
        patch(f'{MODULE}.simulate_redeem_position', new=simulate_mock),
        patch(f'{MODULE}.tx_redeem_position', new=submit_mock),
        patch(f'{MODULE}.MIN_CAPPED_REDEEM_ASSETS', min_capped_redeem_assets),
    ):
        yield {
            'submit_mock': submit_mock,
            'simulate_mock': simulate_mock,
            'get_withdrawable': get_withdrawable,
            'redeem_sub_vaults_mock': redeem_sub_vaults_mock,
            'simulate_sub_vaults_mock': simulate_sub_vaults_mock,
            'wait_synced': wait_synced,
            'update_state_mock': update_state_mock,
            'get_vault_os_token_position': get_vault_os_token_position_mock,
            'create_converter_mock': create_converter_mock,
        }


def _submitted_position(mocks: dict[str, MagicMock], index: int = 0) -> OsTokenPosition:
    """Return the position passed to the Nth tx_redeem_position call."""
    return mocks['submit_mock'].call_args_list[index].kwargs['position']


@contextmanager
def _mock_process(
    positions: list[OsTokenPosition] | None = None,
    mock_assign: bool = True,
    live_shares: list[int] | None = None,
) -> Generator[dict[str, MagicMock], None, None]:
    """Common mock setup for process() tests."""
    positions = positions or []
    mock_client = MagicMock()
    block_number_future: asyncio.Future[BlockNumber] = asyncio.Future()
    block_number_future.set_result(BlockNumber(101))
    mock_client.eth.block_number = block_number_future

    with (
        patch(f'{MODULE}.check_gas_price', new=AsyncMock(return_value=True)),
        patch(f'{MODULE}.tx_process_exit_queue', new=AsyncMock()),
        patch(f'{MODULE}.os_token_redeemer_contract') as mock_redeemer,
        patch(
            f'{MODULE}.create_os_token_converter',
            new=AsyncMock(return_value=make_converter()),
        ) as mock_create_converter,
        patch(f'{MODULE}.settings') as mock_settings,
        patch(f'{MODULE}.get_finalized_block_number', new=AsyncMock(return_value=BlockNumber(100))),
        patch(f'{MODULE}.update_positions_cache', new=AsyncMock()),
        patch(
            f'{MODULE}.cached_fetch_positions_from_ipfs',
            new=AsyncMock(return_value=positions),
        ),
        patch(
            f'{MODULE}.fetch_positions_with_processed_shares',
            new=AsyncMock(return_value=positions),
        ),
        (
            patch(
                f'{MODULE}.assign_shares_to_redeem_at_block',
                new=AsyncMock(return_value=positions),
            )
            if mock_assign
            else nullcontext()
        ),
        (
            nullcontext()
            if mock_assign
            else patch(
                'src.redemptions.tasks.iter_live_shares',
                new=make_async_gen(live_shares or []),
            )
        ),
        patch(
            f'{MODULE}.update_processed_shares_cache',
            new=AsyncMock(),
        ),
        patch(
            f'{MODULE}.redeem_positions',
            new=AsyncMock(),
        ) as mock_redeem,
        patch(
            f'{MODULE}.update_vaults_state',
            new=AsyncMock(return_value=True),
        ) as mock_update_state,
        patch(f'{MODULE}.execution_client', new=mock_client),
    ):
        mock_settings.network_config.VAULT_BALANCE_SYMBOL = 'ETH'
        mock_redeemer.can_process_exit_queue = AsyncMock(return_value=False)
        yield {
            'mock_redeemer': mock_redeemer,
            'mock_redeem': mock_redeem,
            'mock_update_state': mock_update_state,
            'mock_create_converter': mock_create_converter,
        }


def make_converter(total_assets: int = 110, total_shares: int = 100) -> OsTokenConverter:
    return OsTokenConverter(Wei(total_assets), Wei(total_shares))
