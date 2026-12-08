import random
from contextlib import contextmanager
from decimal import Decimal
from unittest import mock

import pytest
from eth_typing import BlockNumber, ChecksumAddress, HexStr
from sw_utils.tests import faker
from web3 import Web3
from web3.types import Wei

from src.common.tests.utils import parse_wei
from src.config.settings import OS_TOKEN_REDEEMER_CHUNK_SIZE
from src.redemptions.contracts import os_token_redeemer_contract
from src.redemptions.fetch_positions import ipfs_fetch_client
from src.redemptions.os_token_converter import (
    OsTokenConverter,
    create_os_token_converter,
    os_token_vault_controller_contract,
)
from src.redemptions.tasks import (
    aggregate_redemption_assets_by_vaults,
    assign_shares_to_redeem_at_block,
    get_redemption_assets,
)
from src.redemptions.tests.factories import (
    create_redeemable_positions,
    make_async_gen,
    make_position,
)
from src.redemptions.typings import OsTokenPosition, RedeemablePositions

VAULT_1 = Web3.to_checksum_address('0x' + '11' * 20)
VAULT_2 = Web3.to_checksum_address('0x' + '22' * 20)
OWNER_1 = Web3.to_checksum_address('0x' + '33' * 20)
META_VAULT = Web3.to_checksum_address('0x' + '55' * 20)
OWNER_2 = Web3.to_checksum_address('0x' + '44' * 20)


class TestGetRedemptionAssets:
    async def test_zero_nonce(self) -> None:
        with mock.patch.object(os_token_redeemer_contract, 'nonce', return_value=0):
            assert await get_redemption_assets(BlockNumber(100)) == Wei(0)

    @pytest.mark.parametrize(
        'operator_vault, expected',
        [
            pytest.param(VAULT_1, Wei(100), id='regular vault'),
            pytest.param(VAULT_2, Wei(300), id='meta vault sub vault'),
            pytest.param(OWNER_1, Wei(0), id='vault without redemptions'),
        ],
    )
    async def test_includes_meta_vault_redemptions(
        self, operator_vault: ChecksumAddress, expected: Wei
    ) -> None:
        """Redemptions of meta vaults are passed down to their sub vaults."""
        aggregated = {VAULT_1: Wei(100), META_VAULT: Wei(300)}
        distributed = {VAULT_1: Wei(100), META_VAULT: Wei(300), VAULT_2: Wei(300)}
        protocol_config = mock.MagicMock(os_token_redeem_multiplier=1)
        module = 'src.redemptions.tasks'

        with (
            mock.patch.object(os_token_redeemer_contract, 'nonce', return_value=1),
            mock.patch.object(os_token_redeemer_contract, 'queued_shares', return_value=400),
            mock.patch(f'{module}.get_finalized_block_number', return_value=BlockNumber(90)),
            mock.patch(f'{module}.update_positions_cache'),
            mock.patch(f'{module}.update_processed_shares_cache'),
            mock.patch(
                f'{module}.create_os_token_converter',
                return_value=OsTokenConverter(Wei(1), Wei(1)),
            ),
            mock.patch(f'{module}.get_protocol_config', return_value=protocol_config),
            mock.patch(f'{module}.aggregate_redemption_assets_by_vaults', return_value=aggregated),
            mock.patch(
                f'{module}.distribute_meta_vault_redemption_assets', return_value=distributed
            ) as distribute_mock,
            mock.patch(f'{module}.settings') as mock_settings,
        ):
            mock_settings.vault = operator_vault
            assert await get_redemption_assets(BlockNumber(100)) == expected

        distribute_mock.assert_awaited_once_with(
            vault_to_redemption_assets=aggregated, block_number=BlockNumber(100)
        )


class TestAssignSharesToRedeem:
    async def test_all_shares_processed(self) -> None:
        pos = make_position(leaf_shares=1000, processed_shares=1000)
        result = await self.assign([pos], total_redemption_shares=Wei(10**18), live_shares=[])
        assert result == []

    async def test_partial_processed_shares(self) -> None:
        pos = make_position(leaf_shares=1000, processed_shares=300)
        result = await self.assign([pos], total_redemption_shares=Wei(10**18), live_shares=[700])
        assert len(result) == 1
        assert result[0].processed_shares == Wei(300)
        assert result[0].unprocessed_shares == Wei(700)
        assert result[0].shares_to_redeem == Wei(700)
        assert result[0].leaf_shares == Wei(1000)

    async def test_multiple_positions_mixed(self) -> None:
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=1000)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=2000, processed_shares=500)

        # Live shares are fetched only for the unprocessed pos2.
        result = await self.assign(
            [pos1, pos2], total_redemption_shares=Wei(10**18), live_shares=[1500]
        )
        assert len(result) == 1
        assert result[0].owner == OWNER_2
        assert result[0].processed_shares == Wei(500)
        assert result[0].unprocessed_shares == Wei(1500)
        assert result[0].shares_to_redeem == Wei(1500)

    async def test_cap_trims_last_position(self) -> None:
        pos = make_position(leaf_shares=1000, processed_shares=0)
        result = await self.assign([pos], total_redemption_shares=Wei(400), live_shares=[1000])
        assert len(result) == 1
        assert result[0].processed_shares == Wei(0)
        assert result[0].unprocessed_shares == Wei(1000)
        assert result[0].shares_to_redeem == Wei(400)

    async def test_cap_stops_after_first_position(self) -> None:
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=2000, processed_shares=0)

        result = await self.assign(
            [pos1, pos2], total_redemption_shares=Wei(1000), live_shares=[1000, 2000]
        )
        assert len(result) == 1
        assert result[0].owner == OWNER_1
        assert result[0].processed_shares == Wei(0)
        assert result[0].unprocessed_shares == Wei(1000)
        assert result[0].shares_to_redeem == Wei(1000)

    async def test_live_shares_caps_position_and_frees_budget(self) -> None:
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=2000, processed_shares=0)

        result = await self.assign(
            [pos1, pos2], total_redemption_shares=Wei(1000), live_shares=[400, 2000]
        )
        assert len(result) == 2
        assert result[0].owner == OWNER_1
        assert result[0].shares_to_redeem == Wei(400)
        assert result[0].leaf_shares == Wei(1000)
        assert result[1].owner == OWNER_2
        assert result[1].shares_to_redeem == Wei(600)
        assert result[1].leaf_shares == Wei(2000)

    async def test_live_shares_zero_skips_position_entirely(self) -> None:
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=2000, processed_shares=0)

        result = await self.assign(
            [pos1, pos2], total_redemption_shares=Wei(10**18), live_shares=[0, 2000]
        )
        assert len(result) == 1
        assert result[0].owner == OWNER_2
        assert result[0].shares_to_redeem == Wei(2000)

    @staticmethod
    async def assign(
        positions: list[OsTokenPosition], total_redemption_shares: Wei, live_shares: list[int]
    ) -> list[OsTokenPosition]:
        with mock.patch('src.redemptions.tasks.iter_live_shares', new=make_async_gen(live_shares)):
            return await assign_shares_to_redeem_at_block(
                positions,
                total_redemption_shares=total_redemption_shares,
                block_number=BlockNumber(123),
            )


class TestAssignSharesToRedeemAtBlock:
    async def test_live_shares_fetched_at_block_and_cap_budget(self) -> None:
        pos1 = make_position(vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=2000, processed_shares=0)
        iter_live_shares_mock = mock.MagicMock(side_effect=make_async_gen([0, 2000]))

        with mock.patch('src.redemptions.tasks.iter_live_shares', new=iter_live_shares_mock):
            result = await assign_shares_to_redeem_at_block(
                [pos1, pos2],
                total_redemption_shares=Wei(1500),
                block_number=BlockNumber(123),
            )

        iter_live_shares_mock.assert_called_once_with([pos1, pos2], BlockNumber(123))
        assert len(result) == 1
        assert result[0].owner == OWNER_2
        assert result[0].shares_to_redeem == Wei(1500)

    async def test_fully_processed_positions_excluded_from_live_shares_fetch(self) -> None:
        processed = make_position(
            vault=VAULT_1, owner=OWNER_1, leaf_shares=1000, processed_shares=1000
        )
        nearly_processed = make_position(
            vault=VAULT_1, owner=OWNER_2, leaf_shares=1000, processed_shares=999
        )
        pos1 = make_position(vault=VAULT_2, owner=OWNER_1, leaf_shares=1000, processed_shares=0)
        pos2 = make_position(vault=VAULT_2, owner=OWNER_2, leaf_shares=2000, processed_shares=0)
        iter_live_shares_mock = mock.MagicMock(side_effect=make_async_gen([400, 2000]))

        with mock.patch('src.redemptions.tasks.iter_live_shares', new=iter_live_shares_mock):
            result = await assign_shares_to_redeem_at_block(
                [processed, pos1, nearly_processed, pos2],
                total_redemption_shares=Wei(1000),
                block_number=BlockNumber(123),
            )

        iter_live_shares_mock.assert_called_once_with([pos1, pos2], BlockNumber(123))
        assert [position.owner for position in result] == [OWNER_1, OWNER_2]
        assert [position.shares_to_redeem for position in result] == [Wei(400), Wei(600)]

    @pytest.mark.parametrize(
        'total_redemption_shares, processed_shares',
        [
            pytest.param(Wei(1000), 1000, id='all positions processed'),
            pytest.param(Wei(0), 0, id='zero budget'),
        ],
    )
    async def test_no_live_shares_fetch_when_nothing_to_assign(
        self, total_redemption_shares: Wei, processed_shares: int
    ) -> None:
        pos = make_position(leaf_shares=1000, processed_shares=processed_shares)
        iter_live_shares_mock = mock.MagicMock(side_effect=make_async_gen([1000]))

        with mock.patch('src.redemptions.tasks.iter_live_shares', new=iter_live_shares_mock):
            result = await assign_shares_to_redeem_at_block(
                [pos],
                total_redemption_shares=total_redemption_shares,
                block_number=BlockNumber(123),
            )

        assert result == []
        iter_live_shares_mock.assert_not_called()


class TestAggregateRedemptionAssetsByVaults:
    async def test_redeemable_positions_empty(self):
        redeemable_positions = RedeemablePositions(merkle_root=HexStr('0x'), ipfs_hash='')
        total_redemption_assets = Web3.to_wei(100, 'ether')

        with self.patch(redeemable_positions=redeemable_positions):
            os_token_converter = await create_os_token_converter()
            redemption_assets_by_vaults = await aggregate_redemption_assets_by_vaults(
                total_redemption_assets,
                nonce=0,
                os_token_converter=os_token_converter,
                block_number=BlockNumber(0),
            )
            assert redemption_assets_by_vaults == {}

    @pytest.mark.parametrize(
        'total_redemption_assets, leaf_shares, processed_shares, expected_redeemed_assets',
        [
            # Case 1. Total redemption shares exceeds total leaf shares
            parse_wei(['100 ether', '10 ether', '0 ether', '11 ether']),
            parse_wei(['100 ether', '10 ether', '2 ether', '8.8 ether']),
            parse_wei(['100 ether', '10 ether', '10 ether', '0 ether']),
            parse_wei(['100 ether', '10 ether', '11 ether', '0 ether']),
            #
            # Case 2. Total redemption shares is less than total leaf shares
            parse_wei(['1.1 ether', '10 ether', '0 ether', '1.1 ether']),
        ],
    )
    async def test_redeemable_positions_1_vault(
        self, total_redemption_assets, leaf_shares, processed_shares, expected_redeemed_assets
    ):
        """
        The case of single vault.
        """
        vault_1 = faker.eth_address()
        redeemable_positions_ipfs_data = [
            {
                'owner': faker.eth_address(),
                'vault': vault_1,
                'leaf_shares': leaf_shares,
            }
        ]
        processed_shares_batch = [processed_shares]

        with self.patch(
            redeemable_positions_ipfs_data=redeemable_positions_ipfs_data,
            processed_shares=processed_shares_batch,
        ):
            os_token_converter = await create_os_token_converter()
            redemption_assets_by_vaults = await aggregate_redemption_assets_by_vaults(
                total_redemption_assets,
                nonce=0,
                os_token_converter=os_token_converter,
                block_number=BlockNumber(0),
            )
            assert len(redemption_assets_by_vaults) <= 1  # length can be 0 if no assets to redeem
            assert redemption_assets_by_vaults.get(vault_1, Wei(0)) == expected_redeemed_assets

    @pytest.mark.parametrize(
        'total_redemption_assets, leaf_shares, processed_shares, expected_redeemed_assets',
        [
            # Case 1. Total redemption shares exceeds total leaf shares
            parse_wei(
                [
                    '100 ether',
                    {'vault_1': '10 ether', 'vault_2': '20 ether'},  # leaf shares
                    {'vault_1': '0 ether', 'vault_2': '0 ether'},  # processed shares
                    {'vault_1': '11 ether', 'vault_2': '22 ether'},  # expected redeemed assets
                ]
            ),
            #
            # Case 2. Total redemption shares is greater than vault 1 leaf shares
            # but less than total leaf shares
            parse_wei(
                [
                    '15 ether',
                    {'vault_1': '10 ether', 'vault_2': '20 ether'},  # leaf shares
                    {'vault_1': '0 ether', 'vault_2': '0 ether'},  # processed shares
                    {'vault_1': '11 ether', 'vault_2': '4 ether'},  # expected redeemed assets
                ]
            ),
            # Case 3. Total redemption shares is less than vault 1 leaf shares
            parse_wei(
                [
                    '5 ether',
                    {'vault_1': '10 ether', 'vault_2': '20 ether'},  # leaf shares
                    {'vault_1': '0 ether', 'vault_2': '0 ether'},  # processed shares
                    {'vault_1': '5 ether', 'vault_2': '0 ether'},  # expected redeemed assets
                ]
            ),
        ],
    )
    async def test_redeemable_positions_2_vaults(
        self, total_redemption_assets, leaf_shares, processed_shares, expected_redeemed_assets
    ):
        """
        The case of two vaults.
        """
        vault_1 = faker.eth_address()
        vault_2 = faker.eth_address()
        redeemable_positions_ipfs_data = [
            {
                'owner': faker.eth_address(),
                'vault': vault_1,
                'leaf_shares': leaf_shares['vault_1'],
            },
            {
                'owner': faker.eth_address(),
                'vault': vault_2,
                'leaf_shares': leaf_shares['vault_2'],
            },
        ]
        processed_shares_batch = [processed_shares['vault_1'], processed_shares['vault_2']]

        with self.patch(
            redeemable_positions_ipfs_data=redeemable_positions_ipfs_data,
            processed_shares=processed_shares_batch,
        ):
            os_token_converter = await create_os_token_converter()
            redemption_assets_by_vaults = await aggregate_redemption_assets_by_vaults(
                total_redemption_assets,
                nonce=0,
                os_token_converter=os_token_converter,
                block_number=BlockNumber(0),
            )
            # length can be less than 2 if no assets to redeem
            assert len(redemption_assets_by_vaults) <= 2
            # allow 1 wei difference due to rounding
            assert (
                abs(
                    redemption_assets_by_vaults.get(vault_1, Wei(0))
                    - expected_redeemed_assets['vault_1']
                )
                <= 1
            )
            assert (
                abs(
                    redemption_assets_by_vaults.get(vault_2, Wei(0))
                    - expected_redeemed_assets['vault_2']
                )
                <= 1
            )

    async def test_2_vaults_many_users(self):
        """
        The case of two vaults with many users.
        """
        vault_1 = faker.eth_address()
        vault_2 = faker.eth_address()
        redeemable_positions_ipfs_data = []
        processed_shares = []
        redemption_shares_vault_1 = 0
        redemption_shares_vault_2 = 0

        redemption_users_count_per_vault = int(1.5 * OS_TOKEN_REDEEMER_CHUNK_SIZE)
        processed_shares_max_index = 50

        # Create 50 users per vault
        for index in range(50):
            leaf_shares_1 = Web3.to_wei(random.randint(1, 5), 'ether')
            redeemable_positions_ipfs_data.append(
                {
                    'owner': faker.eth_address(),
                    'vault': vault_1,
                    'leaf_shares': leaf_shares_1,
                }
            )
            if index < redemption_users_count_per_vault:
                redemption_shares_vault_1 += Web3.to_wei(1, 'ether')

            if index < processed_shares_max_index:
                processed_shares.append(leaf_shares_1 - Web3.to_wei(1, 'ether'))

            leaf_shares_2 = Web3.to_wei(random.randint(1, 5), 'ether')
            redeemable_positions_ipfs_data.append(
                {
                    'owner': faker.eth_address(),
                    'vault': vault_2,
                    'leaf_shares': leaf_shares_2,
                }
            )

            if index < redemption_users_count_per_vault:
                redemption_shares_vault_2 += Web3.to_wei('0.5', 'ether')

            if index < processed_shares_max_index:
                processed_shares.append(leaf_shares_2 - Web3.to_wei('0.5', 'ether'))

        total_redemption_shares = redemption_shares_vault_1 + redemption_shares_vault_2
        total_redemption_assets = total_redemption_shares * Decimal('1.1')

        with self.patch(
            redeemable_positions_ipfs_data=redeemable_positions_ipfs_data,
            processed_shares=processed_shares,
        ):
            os_token_converter = await create_os_token_converter()
            redemption_assets_by_vaults = await aggregate_redemption_assets_by_vaults(
                total_redemption_assets,
                nonce=0,
                os_token_converter=os_token_converter,
                block_number=BlockNumber(0),
            )
            assert len(redemption_assets_by_vaults) == 2
            assert redemption_assets_by_vaults[vault_1] == redemption_shares_vault_1 * Decimal(
                '1.1'
            )
            assert redemption_assets_by_vaults[vault_2] == redemption_shares_vault_2 * Decimal(
                '1.1'
            )

    async def test_zero_live_position_frees_budget_for_later_vault(self):
        """An owner who repaid or was liquidated after the file was published
        (live_shares == 0) contributes nothing to its vault's target; the freed
        budget is still available for a later position in the file."""
        vault_1 = faker.eth_address()
        vault_2 = faker.eth_address()
        redeemable_positions_ipfs_data = [
            {
                'owner': faker.eth_address(),
                'vault': vault_1,
                'leaf_shares': Web3.to_wei(10, 'ether'),
            },
            {
                'owner': faker.eth_address(),
                'vault': vault_2,
                'leaf_shares': Web3.to_wei(10, 'ether'),
            },
        ]
        total_redemption_assets = Web3.to_wei(11, 'ether')

        with self.patch(
            redeemable_positions_ipfs_data=redeemable_positions_ipfs_data,
            processed_shares=[0, 0],
            live_shares=[0, Web3.to_wei(10, 'ether')],
        ):
            os_token_converter = await create_os_token_converter()
            redemption_assets_by_vaults = await aggregate_redemption_assets_by_vaults(
                total_redemption_assets,
                nonce=0,
                os_token_converter=os_token_converter,
                block_number=BlockNumber(0),
            )
            assert vault_1 not in redemption_assets_by_vaults
            assert redemption_assets_by_vaults[vault_2] == Web3.to_wei(11, 'ether')

    @contextmanager
    def patch(
        self,
        os_token_assets_to_shares_ratio: Decimal = Decimal('1.1'),
        redeemable_positions: RedeemablePositions | None = None,
        redeemable_positions_ipfs_data: list[dict] | None = None,
        processed_shares: list[int] | None = None,
        live_shares: list[int] | None = None,
    ):
        if redeemable_positions is None:
            redeemable_positions = create_redeemable_positions()

        total_assets = Web3.to_wei(100 * os_token_assets_to_shares_ratio, 'ether')
        total_shares = Web3.to_wei(100, 'ether')

        redeemable_positions_ipfs_data = redeemable_positions_ipfs_data or []

        if processed_shares is None:
            processed_shares = [0] * len(redeemable_positions_ipfs_data)

        if live_shares is None:
            # No live-position cap by default: live shares match leaf shares, so
            # aggregation behaves exactly as if every owner still holds the full position.
            live_shares = [int(item['leaf_shares']) for item in redeemable_positions_ipfs_data]

        with (
            mock.patch.object(
                os_token_redeemer_contract,
                'redeemable_positions',
                return_value=redeemable_positions,
            ),
            mock.patch.object(os_token_redeemer_contract, 'nonce', return_value=0),
            mock.patch.object(
                os_token_vault_controller_contract, 'total_assets', return_value=total_assets
            ),
            mock.patch.object(
                os_token_vault_controller_contract, 'total_shares', return_value=total_shares
            ),
            mock.patch.object(
                ipfs_fetch_client, 'fetch_json', return_value=redeemable_positions_ipfs_data
            ),
            mock.patch(
                'src.redemptions.fetch_positions.iter_processed_shares',
                new=make_async_gen(processed_shares),
            ),
            mock.patch(
                'src.redemptions.tasks.iter_live_shares',
                new=make_async_gen(live_shares),
            ),
        ):
            yield
