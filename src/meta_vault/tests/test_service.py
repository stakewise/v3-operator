from contextlib import contextmanager
from typing import Any, Callable, Generator
from unittest.mock import AsyncMock, patch

import pytest
from eth_typing import BlockNumber, ChecksumAddress
from sw_utils.tests import faker
from web3 import Web3
from web3.exceptions import ContractCustomError
from web3.types import Wei

from src.meta_vault.contracts import MetaVaultContract, SubVaultsRegistryContract
from src.meta_vault.service import distribute_meta_vault_redemption_assets
from src.meta_vault.typings import SubVaultRedemption

CalculateRedemptions = Callable[[ChecksumAddress, Wei], list[SubVaultRedemption]]


@pytest.fixture
def vaults() -> dict[str, ChecksumAddress]:
    return {
        'vault1': faker.eth_address(),
        'vault2': faker.eth_address(),
        'meta_vault': faker.eth_address(),
        'meta_vault2': faker.eth_address(),
        'nested_meta_vault': faker.eth_address(),
        'sub_vault1': faker.eth_address(),
        'sub_vault2': faker.eth_address(),
    }


class TestDistributeMetaVaultRedemptionAssets:
    async def test_distribute_no_meta_vaults(self, vaults: dict[str, ChecksumAddress]) -> None:
        """Regular vaults are returned unchanged.

        vault1 (regular)   redemptions 100
        vault2 (regular)   redemptions 200
        """
        assets = {
            vaults['vault1']: Wei(100),
            vaults['vault2']: Wei(200),
        }

        with _mock_meta_vaults(sub_vaults={}, calculate=lambda _vault, _assets: []):
            result = await distribute_meta_vault_redemption_assets(assets)

        assert result == {
            vaults['vault1']: Wei(100),
            vaults['vault2']: Wei(200),
        }

    async def test_distribute_single_meta_vault(self, vaults: dict[str, ChecksumAddress]) -> None:
        """A meta vault's redemptions are split across its sub vaults.

        meta_vault (meta)   redemptions 300
        │
        ├── 120 ──► sub_vault1 (regular)
        └── 180 ──► sub_vault2 (regular)

        vault1 (regular)    redemptions 100
        """
        assets = {
            vaults['meta_vault']: Wei(300),
            vaults['vault1']: Wei(100),
        }
        sub_vault_redemptions = [
            SubVaultRedemption(vault=vaults['sub_vault1'], assets=Wei(120)),
            SubVaultRedemption(vault=vaults['sub_vault2'], assets=Wei(180)),
        ]

        with _mock_meta_vaults(
            sub_vaults={vaults['meta_vault']: [vaults['sub_vault1'], vaults['sub_vault2']]},
            calculate=lambda _vault, _assets: sub_vault_redemptions,
        ):
            result = await distribute_meta_vault_redemption_assets(assets)

        assert result == {
            vaults['vault1']: Wei(100),
            vaults['meta_vault']: Wei(300),
            vaults['sub_vault1']: Wei(120),
            vaults['sub_vault2']: Wei(180),
        }

    async def test_distribute_nested_meta_vaults(self, vaults: dict[str, ChecksumAddress]) -> None:
        """A nested meta vault's share is split further across its own sub vaults.

        meta_vault (meta)   redemptions 500
        │
        ├── 300 ──► nested_meta_vault (meta)
        │           │
        │           ├── 100 ──► sub_vault1 (regular)
        │           └── 200 ──► sub_vault2 (regular)
        │
        └── 200 ──► vault2 (regular)
        """
        assets = {vaults['meta_vault']: Wei(500)}
        redemptions = {
            # meta_vault splits to nested_meta_vault and vault2
            vaults['meta_vault']: [
                SubVaultRedemption(vault=vaults['nested_meta_vault'], assets=Wei(300)),
                SubVaultRedemption(vault=vaults['vault2'], assets=Wei(200)),
            ],
            # nested_meta_vault splits to sub_vault1 and sub_vault2
            vaults['nested_meta_vault']: [
                SubVaultRedemption(vault=vaults['sub_vault1'], assets=Wei(100)),
                SubVaultRedemption(vault=vaults['sub_vault2'], assets=Wei(200)),
            ],
        }

        with _mock_meta_vaults(
            sub_vaults={
                vaults['meta_vault']: [vaults['nested_meta_vault'], vaults['vault2']],
                vaults['nested_meta_vault']: [vaults['sub_vault1'], vaults['sub_vault2']],
            },
            calculate=lambda vault, _assets: redemptions[vault],
        ):
            result = await distribute_meta_vault_redemption_assets(assets)

        assert result == {
            vaults['meta_vault']: Wei(500),
            vaults['nested_meta_vault']: Wei(300),
            vaults['vault2']: Wei(200),
            vaults['sub_vault1']: Wei(100),
            vaults['sub_vault2']: Wei(200),
        }

    async def test_distribute_mixed_meta_and_non_meta(
        self, vaults: dict[str, ChecksumAddress]
    ) -> None:
        """A meta vault is split while regular vaults next to it are returned unchanged.

        meta_vault (meta)   redemptions 150
        │
        ├── 60 ──► sub_vault1 (regular)
        └── 90 ──► sub_vault2 (regular)

        vault1 (regular)    redemptions 50
        vault2 (regular)    redemptions 75
        """
        assets = {
            vaults['vault1']: Wei(50),
            vaults['meta_vault']: Wei(150),
            vaults['vault2']: Wei(75),
        }
        sub_vault_redemptions = [
            SubVaultRedemption(vault=vaults['sub_vault1'], assets=Wei(60)),
            SubVaultRedemption(vault=vaults['sub_vault2'], assets=Wei(90)),
        ]

        with _mock_meta_vaults(
            sub_vaults={vaults['meta_vault']: [vaults['sub_vault1'], vaults['sub_vault2']]},
            calculate=lambda _vault, _assets: sub_vault_redemptions,
        ):
            result = await distribute_meta_vault_redemption_assets(assets)

        assert result == {
            vaults['vault1']: Wei(50),
            vaults['meta_vault']: Wei(150),
            vaults['vault2']: Wei(75),
            vaults['sub_vault1']: Wei(60),
            vaults['sub_vault2']: Wei(90),
        }

    async def test_meta_vault_with_own_redemptions_and_parent_split_once(
        self, vaults: dict[str, ChecksumAddress]
    ) -> None:
        """A meta vault with its own redemptions that is also a sub vault is split once.

            A (meta)   withdrawable 0,   redemptions 200
            │
            ▼
            B (meta)   withdrawable 100, redemptions 300
            │
            ▼
            V (regular)

        B must be split once with 300 + 200, so its withdrawable assets are deducted
        once: V gets 500 - 100 = 400, not (300 - 100) + (200 - 100) = 300.
        """
        meta_a, meta_b, vault_v = (
            vaults['meta_vault'],
            vaults['nested_meta_vault'],
            vaults['vault1'],
        )
        withdrawable = {meta_a: Wei(0), meta_b: Wei(100)}
        sub_vault = {meta_a: meta_b, meta_b: vault_v}

        def calculate(vault: ChecksumAddress, assets: Wei) -> list[SubVaultRedemption]:
            # Same deduction as SubVaultsRegistry._calculateSubVaultsRedemptions
            return [SubVaultRedemption(sub_vault[vault], Wei(assets - withdrawable[vault]))]

        with _mock_meta_vaults(
            sub_vaults={meta_a: [meta_b], meta_b: [vault_v]}, calculate=calculate
        ) as calculate_mock:
            result = await distribute_meta_vault_redemption_assets(
                {meta_b: Wei(300), meta_a: Wei(200)}
            )

        assert result == {meta_a: Wei(200), meta_b: Wei(500), vault_v: Wei(400)}
        assert [call.args[1:] for call in calculate_mock.await_args_list] == [
            (Wei(200),),
            (Wei(500),),
        ]

    async def test_meta_vault_with_two_parents_split_once(
        self, vaults: dict[str, ChecksumAddress]
    ) -> None:
        """A meta vault shared by two parent meta vaults is split once with the sum.

            parent1 (meta)          parent2 (meta)
            redemptions 100         redemptions 200
                   │                       │
                   └───────────┬───────────┘
                               ▼
                        shared (meta)   withdrawable 50
                               │
                               ▼
                         V (regular)

        shared gets 100 + 200 = 300 and is split once: V gets 300 - 50 = 250.
        """
        parent1, parent2 = vaults['meta_vault'], vaults['meta_vault2']
        shared, vault_v = vaults['nested_meta_vault'], vaults['vault1']

        def calculate(vault: ChecksumAddress, assets: Wei) -> list[SubVaultRedemption]:
            if vault == shared:
                return [SubVaultRedemption(vault_v, Wei(assets - 50))]
            return [SubVaultRedemption(shared, assets)]

        with _mock_meta_vaults(
            sub_vaults={parent1: [shared], parent2: [shared], shared: [vault_v]},
            calculate=calculate,
        ) as calculate_mock:
            result = await distribute_meta_vault_redemption_assets(
                {parent1: Wei(100), parent2: Wei(200)}
            )

        assert result == {
            parent1: Wei(100),
            parent2: Wei(200),
            shared: Wei(300),
            vault_v: Wei(250),
        }
        assert calculate_mock.await_count == 3

    async def test_reverting_meta_vault_keeps_its_assets(
        self, vaults: dict[str, ChecksumAddress]
    ) -> None:
        """A meta vault whose calculateSubVaultsRedemptions reverts is not split, and
        the other meta vaults are still split.

            meta_vault (meta)   redemptions 300   ✗ reverts with NotHarvested
            │
            └──► sub_vault1 (regular)

            meta_vault2 (meta)  redemptions 100
            │
            └── 100 ──► sub_vault2 (regular)
        """
        reverting, healthy = vaults['meta_vault'], vaults['meta_vault2']
        not_harvested = ContractCustomError(
            'NotHarvested', data=Web3.to_hex(Web3.keccak(text='NotHarvested()')[:4])
        )

        def calculate(vault: ChecksumAddress, assets: Wei) -> list[SubVaultRedemption]:
            if vault == reverting:
                raise not_harvested
            return [SubVaultRedemption(vaults['sub_vault2'], assets)]

        with (
            _mock_meta_vaults(
                sub_vaults={reverting: [vaults['sub_vault1']], healthy: [vaults['sub_vault2']]},
                calculate=calculate,
            ),
            patch('src.meta_vault.service.logger') as logger_mock,
        ):
            result = await distribute_meta_vault_redemption_assets(
                {reverting: Wei(300), healthy: Wei(100)}
            )

        assert result == {
            reverting: Wei(300),
            healthy: Wei(100),
            vaults['sub_vault2']: Wei(100),
        }
        logger_mock.warning.assert_called_once()
        assert logger_mock.warning.call_args.args[1:] == (reverting, 'NotHarvested()')

    async def test_rpc_error_raised(self, vaults: dict[str, ChecksumAddress]) -> None:
        """Errors other than contract reverts are not swallowed."""

        def calculate(_vault: ChecksumAddress, _assets: Wei) -> list[SubVaultRedemption]:
            raise ConnectionError('RPC is down')

        with _mock_meta_vaults(
            sub_vaults={vaults['meta_vault']: [vaults['sub_vault1']]}, calculate=calculate
        ):
            with pytest.raises(ConnectionError):
                await distribute_meta_vault_redemption_assets({vaults['meta_vault']: Wei(300)})


@contextmanager
def _mock_meta_vaults(
    sub_vaults: dict[ChecksumAddress, list[ChecksumAddress]],
    calculate: CalculateRedemptions,
) -> Generator[AsyncMock, None, None]:
    """Mock a tree of meta vaults.

    ``sub_vaults`` maps every meta vault to its direct sub vaults; other vaults are
    regular vaults. ``calculate`` returns calculateSubVaultsRedemptions of a meta vault.
    The sub vaults registry address equals the meta vault address.
    Yields the calculate_sub_vaults_redemptions mock, called with (meta vault, assets).
    """

    async def sub_vaults_registry(self: Any) -> ChecksumAddress:
        return self.address

    async def get_sub_vaults(
        self: Any, block_number: BlockNumber | None = None
    ) -> list[ChecksumAddress]:
        return sub_vaults[self.address]

    calculate_mock = AsyncMock(side_effect=calculate)

    async def calculate_sub_vaults_redemptions(
        self: Any, assets: Wei, block_number: BlockNumber | None = None
    ) -> list[SubVaultRedemption]:
        return await calculate_mock(self.address, assets)

    with (
        patch(
            'src.meta_vault.service.is_meta_vault',
            new=AsyncMock(side_effect=lambda vault: vault in sub_vaults),
        ),
        patch.object(MetaVaultContract, 'sub_vaults_registry', new=sub_vaults_registry),
        patch.object(SubVaultsRegistryContract, 'get_sub_vaults', new=get_sub_vaults),
        patch.object(
            SubVaultsRegistryContract,
            'calculate_sub_vaults_redemptions',
            new=calculate_sub_vaults_redemptions,
        ),
    ):
        yield calculate_mock
