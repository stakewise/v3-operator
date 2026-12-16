import logging
from contextlib import contextmanager
from unittest.mock import AsyncMock, Mock, patch

import pytest
from eth_typing import BlockNumber, HexStr
from sw_utils import ValidatorStatus
from sw_utils.tests import faker
from web3 import Web3
from web3.types import Gwei, Wei

from src.common.tests.factories import create_chain_head
from src.common.tests.utils import ether_to_gwei, patch_consensus_client
from src.common.typings import ValidatorType
from src.config.settings import MIN_ACTIVATION_BALANCE_GWEI, settings
from src.validators.database import CheckpointCrud, VaultValidatorCrud
from src.validators.exceptions import FundingException
from src.validators.tasks import (
    ValidatorRegistrationSubtask,
    _get_deposits_amounts,
    _get_funding_amounts,
    _parse_vault_validators_dump,
    fetch_vault_validators_public_keys,
    fund_validators_chunk,
    get_vault_assets,
    load_vault_validators,
    register_new_validators,
)
from src.validators.typings import Validator, VaultValidator


@contextmanager
def patch_max_validator_balance(value: Gwei):
    """Pins max validator balance, so tests do not depend on the network default."""
    with patch.object(settings, 'max_validator_balance_gwei', value):
        yield


@pytest.mark.usefixtures('fake_settings')
class TestGetDepositsAmounts:
    """Tests for _get_deposits_amounts"""

    def test_no_assets(self):
        """No deposits when vault assets are below the min activation balance."""
        assert _get_deposits_amounts(0, ValidatorType.V1) == []
        assert _get_deposits_amounts(0, ValidatorType.V2) == []

        assert _get_deposits_amounts(ether_to_gwei(31), ValidatorType.V1) == []
        assert _get_deposits_amounts(ether_to_gwei(31), ValidatorType.V2) == []

    def test_min_activation_balance(self):
        """Both validator types deposit exactly the min activation balance."""
        assert _get_deposits_amounts(ether_to_gwei(32), ValidatorType.V1) == [
            MIN_ACTIVATION_BALANCE_GWEI
        ]
        assert _get_deposits_amounts(ether_to_gwei(32), ValidatorType.V2) == [
            MIN_ACTIVATION_BALANCE_GWEI
        ]

    def test_v1_ignores_remainder(self):
        """V1 deposits fixed 32 ETH chunks, the remainder is left out."""
        assert _get_deposits_amounts(ether_to_gwei(33), ValidatorType.V1) == [
            MIN_ACTIVATION_BALANCE_GWEI,
        ]
        assert _get_deposits_amounts(ether_to_gwei(64), ValidatorType.V1) == [
            MIN_ACTIVATION_BALANCE_GWEI,
            MIN_ACTIVATION_BALANCE_GWEI,
        ]
        assert _get_deposits_amounts(ether_to_gwei(66), ValidatorType.V1) == [
            MIN_ACTIVATION_BALANCE_GWEI,
            MIN_ACTIVATION_BALANCE_GWEI,
        ]

    def test_v2_single_deposit_below_max_balance(self):
        """V2 puts all the assets into a single deposit while below the max balance."""
        assert _get_deposits_amounts(ether_to_gwei(33), ValidatorType.V2) == [ether_to_gwei(33)]
        assert _get_deposits_amounts(ether_to_gwei(64), ValidatorType.V2) == [ether_to_gwei(64)]
        assert _get_deposits_amounts(ether_to_gwei(66), ValidatorType.V2) == [ether_to_gwei(66)]

    def test_v1_large_assets(self):
        """V1 splits large assets into as many 32 ETH deposits as possible."""
        assert (
            _get_deposits_amounts(ether_to_gwei(2048), ValidatorType.V1)
            == [MIN_ACTIVATION_BALANCE_GWEI] * 64
        )
        assert (
            _get_deposits_amounts(ether_to_gwei(2050), ValidatorType.V1)
            == [MIN_ACTIVATION_BALANCE_GWEI] * 64
        )
        assert (
            _get_deposits_amounts(ether_to_gwei(2081), ValidatorType.V1)
            == [MIN_ACTIVATION_BALANCE_GWEI] * 65
        )
        assert (
            _get_deposits_amounts(ether_to_gwei(4096), ValidatorType.V1)
            == [MIN_ACTIVATION_BALANCE_GWEI] * 128
        )

    def test_v2_max_balance(self):
        """V2 deposits the max balance as a single deposit."""
        with patch_max_validator_balance(ether_to_gwei(2000)):
            assert _get_deposits_amounts(ether_to_gwei(2000), ValidatorType.V2) == [
                ether_to_gwei(2000),
            ]

    def test_v2_multiple_of_max_balance(self):
        """V2 splits assets into full max balance deposits."""
        with patch_max_validator_balance(ether_to_gwei(2000)):
            assert _get_deposits_amounts(ether_to_gwei(4000), ValidatorType.V2) == [
                ether_to_gwei(2000),
                ether_to_gwei(2000),
            ]

    def test_v2_above_max_balance(self):
        """V2 caps the first deposit at the max balance and deposits the remainder."""
        with patch_max_validator_balance(ether_to_gwei(2000)):
            assert _get_deposits_amounts(ether_to_gwei(2048), ValidatorType.V2) == [
                ether_to_gwei(2000),
                ether_to_gwei(48),
            ]
            assert _get_deposits_amounts(ether_to_gwei(2050), ValidatorType.V2) == [
                ether_to_gwei(2000),
                ether_to_gwei(50),
            ]
            assert _get_deposits_amounts(ether_to_gwei(2081), ValidatorType.V2) == [
                ether_to_gwei(2000),
                ether_to_gwei(81),
            ]

    def test_v2_remainder_below_min_activation_balance(self):
        """V2 drops the remainder when it is below the min activation balance."""
        with patch_max_validator_balance(ether_to_gwei(2000)):
            assert _get_deposits_amounts(ether_to_gwei(2031), ValidatorType.V2) == [
                ether_to_gwei(2000),
            ]


@pytest.mark.usefixtures('fake_settings')
class TestGetFundingAmounts:
    """Tests for _get_funding_amounts"""

    def test_get_funding_amounts(self):
        with patch_max_validator_balance(ether_to_gwei(2000)):
            public_key_1 = faker.eth_address()
            public_key_2 = faker.eth_address()

            data = _get_funding_amounts(
                {public_key_1: ether_to_gwei(32)}, vault_assets=ether_to_gwei(1)
            )
            assert data == {public_key_1: ether_to_gwei(1)}

            data = _get_funding_amounts(
                {public_key_1: ether_to_gwei(32)}, vault_assets=ether_to_gwei(100)
            )
            assert data == {public_key_1: ether_to_gwei(100)}

            data = _get_funding_amounts(
                {public_key_1: ether_to_gwei(32), public_key_2: ether_to_gwei(33)},
                vault_assets=ether_to_gwei(2100),
            )
            assert data == {
                public_key_2: ether_to_gwei(1967),
                public_key_1: ether_to_gwei(133),
            }

            data = _get_funding_amounts(
                {public_key_1: ether_to_gwei(1989), public_key_2: ether_to_gwei(32)},
                vault_assets=ether_to_gwei(11.5),
            )
            assert data == {
                public_key_1: ether_to_gwei(11),
            }

            data = _get_funding_amounts(
                {public_key_1: ether_to_gwei(32), public_key_2: ether_to_gwei(33)},
                vault_assets=ether_to_gwei(2100.5),
            )
            assert data == {
                public_key_2: ether_to_gwei(1967),
                public_key_1: ether_to_gwei(133.5),
            }


class TestProcessFunding:
    """Tests for ValidatorRegistrationSubtask.process_funding"""

    def setup_method(self):
        self.subtask = ValidatorRegistrationSubtask(keystore=None, relayer=None)

    @staticmethod
    @contextmanager
    def patch_funding_validators_balances(return_value):
        with patch(
            'src.validators.tasks.fetch_funding_validators_balances',
            new_callable=AsyncMock,
            return_value=return_value,
        ):
            yield

    @staticmethod
    @contextmanager
    def patch_is_funding_interval_passed(return_value):
        with patch(
            'src.validators.tasks._is_funding_interval_passed',
            new_callable=AsyncMock,
            return_value=return_value,
        ):
            yield

    @staticmethod
    @contextmanager
    def patch_fund_validators_chunk(return_value):
        with patch(
            'src.validators.tasks.fund_validators_chunk',
            new_callable=AsyncMock,
            return_value=return_value,
        ) as mock_fund:
            yield mock_fund

    @staticmethod
    @contextmanager
    def patch_chain_head_and_consolidations(slot: int = 100):
        """fetch_funding_validators_balances now derives its snapshot from
        get_chain_latest_head and folds in pending consolidations; tests exercising the
        real function stub both so they only need to mock the beacon
        validator/pending-deposit lookups."""
        with (
            patch(
                'src.validators.consensus.get_chain_latest_head',
                new_callable=AsyncMock,
                return_value=create_chain_head(slot=slot),
            ),
            patch(
                'src.validators.consensus.get_pending_consolidations',
                new_callable=AsyncMock,
                return_value=[],
            ),
        ):
            yield

    @staticmethod
    @contextmanager
    def patch_get_latest_vault_v2_validator_public_keys(return_value=None):
        with patch(
            'src.validators.consensus.get_latest_vault_v2_validator_public_keys',
            new_callable=AsyncMock,
            return_value=return_value if return_value is not None else set(),
        ):
            yield

    @pytest.mark.usefixtures('fake_settings')
    async def test_no_funding_validators(self):
        """Returns vault_assets unchanged when no funding validators exist."""
        vault_assets = ether_to_gwei(100)
        with (
            self.patch_funding_validators_balances({}),
            self.patch_fund_validators_chunk(None) as mock_fund,
        ):
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )
        assert result == vault_assets
        mock_fund.assert_not_called()

    @pytest.mark.usefixtures('fake_settings')
    async def test_no_funding_needed(self):
        """Returns vault_assets unchanged when validators are already at max balance."""
        vault_assets = ether_to_gwei(100)
        pub_key = faker.validator_public_key()
        with (
            self.patch_funding_validators_balances({pub_key: settings.max_validator_balance_gwei}),
            self.patch_fund_validators_chunk(None) as mock_fund,
        ):
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )
        assert result == vault_assets
        mock_fund.assert_not_called()

    @pytest.mark.usefixtures('fake_settings')
    async def test_funding_interval_not_passed(self):
        """Defers funding and reserves only the planned amount, registration proceeds
        with the remainder."""
        vault_assets = ether_to_gwei(100)
        pub_key = faker.validator_public_key()
        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_funding_validators_balances({pub_key: ether_to_gwei(32)}),
            self.patch_is_funding_interval_passed(False),
            self.patch_fund_validators_chunk(None) as mock_fund,
        ):
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )
        mock_fund.assert_not_called()
        assert result == ether_to_gwei(68)

    @pytest.mark.usefixtures('fake_settings')
    async def test_funding_interval_not_passed_reserves_all_assets(self):
        """When planned funding would consume all assets, the deferred return is zero."""
        vault_assets = ether_to_gwei(100)
        pub_key = faker.validator_public_key()
        with (
            self.patch_funding_validators_balances({pub_key: Gwei(0)}),
            self.patch_is_funding_interval_passed(False),
            self.patch_fund_validators_chunk(None) as mock_fund,
        ):
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )
        mock_fund.assert_not_called()
        assert result == Gwei(0)

    @pytest.mark.usefixtures('fake_settings')
    async def test_successful_funding_single_validator(self):
        """Funds a single validator and returns remaining vault assets."""
        vault_assets = ether_to_gwei(100)
        pub_key = faker.validator_public_key()
        tx_hash = HexStr('0xabc')

        with (
            self.patch_funding_validators_balances({pub_key: ether_to_gwei(32)}),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(tx_hash) as mock_fund,
        ):
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_called_once()
        call_kwargs = mock_fund.call_args[1]
        assert dict(call_kwargs['validator_fundings']) == {pub_key: vault_assets}
        assert result == Gwei(0)

    @pytest.mark.usefixtures('fake_settings')
    async def test_funding_tx_failed(self):
        """Raises FundingException when fund_validators_chunk returns None."""
        vault_assets = ether_to_gwei(100)
        pub_key = faker.validator_public_key()

        with (
            self.patch_funding_validators_balances({pub_key: ether_to_gwei(32)}),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(None),
        ):
            with pytest.raises(FundingException, match='Funding transaction failed'):
                await self.subtask.process_funding(vault_assets=vault_assets, harvest_params=None)

    @pytest.mark.usefixtures('fake_settings')
    async def test_funding_multiple_validators(self):
        """Funds multiple validators and correctly reduces vault assets."""
        pub_key_1 = faker.validator_public_key()
        pub_key_2 = faker.validator_public_key()
        vault_assets = ether_to_gwei(200)
        tx_hash = HexStr('0xabc')

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_funding_validators_balances(
                {
                    pub_key_1: ether_to_gwei(32),
                    pub_key_2: ether_to_gwei(33),
                }
            ),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(tx_hash) as mock_fund,
        ):
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        # Both validators should be funded
        # max_balance=64, so capacity = 64 - balance for each
        mock_fund.assert_called_once()
        # max_balance=64, capacity = 64 - balance: 32 and 31
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key_1: ether_to_gwei(32),
            pub_key_2: ether_to_gwei(31),
        }
        # 200 - 32 - 31 = 137
        assert result == ether_to_gwei(137)

    # Funding prioritizes highest balances first, so we test both cases:
    # exiting validator has lower balance (32) and higher balance (40)
    # to ensure it's excluded regardless of funding order.
    @pytest.mark.parametrize(
        'active_balance, exiting_balance, exiting_status, active_funded, remainder',
        [
            # capacity=64-40=24, funded=24, remainder=40-24=16
            (40, 32, ValidatorStatus.ACTIVE_EXITING, 24, 16),
            # capacity=64-32=32, funded=32, remainder=40-32=8
            (32, 40, ValidatorStatus.ACTIVE_EXITING, 32, 8),
            (40, 32, ValidatorStatus.ACTIVE_SLASHED, 24, 16),
            (32, 40, ValidatorStatus.ACTIVE_SLASHED, 32, 8),
        ],
    )
    async def test_fetch_funding_filters_exiting_validators(
        self,
        vault_validator_crud,
        compounding_creds,
        active_balance,
        exiting_balance,
        exiting_status,
        active_funded,
        remainder,
    ):
        """fetch_funding_validators_balances excludes exiting/exited validators."""
        pub_key_active = faker.validator_public_key()
        pub_key_exiting = faker.validator_public_key()

        vault_validator_crud.save_vault_validators(
            [
                VaultValidator(public_key=pub_key_active, block_number=1),
                VaultValidator(public_key=pub_key_exiting, block_number=2),
            ]
        )

        consensus_validators_data = [
            {
                'index': '1',
                'balance': str(ether_to_gwei(active_balance)),
                'validator': {
                    'pubkey': pub_key_active[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
            {
                'index': '2',
                'balance': str(ether_to_gwei(exiting_balance)),
                'validator': {
                    'pubkey': pub_key_exiting[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': exiting_status.value,
            },
        ]

        mock_consensus = AsyncMock()
        mock_consensus.get_validators_by_ids.return_value = {'data': consensus_validators_data}
        mock_consensus.get_pending_deposits.return_value = []

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_get_latest_vault_v2_validator_public_keys(),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(HexStr('0xabc')) as mock_fund,
        ):

            vault_assets = ether_to_gwei(40)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        # Only active compounding validator should be funded, not the exiting one
        mock_fund.assert_called_once()
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key_active: ether_to_gwei(active_funded),
        }
        assert result == ether_to_gwei(remainder)

    async def test_fetch_funding_includes_pending_deposits(
        self, vault_validator_crud, compounding_creds
    ):
        """Pending deposits reduce remaining capacity, causing overflow to second validator."""
        pub_key_1 = faker.validator_public_key()
        pub_key_2 = faker.validator_public_key()

        vault_validator_crud.save_vault_validators(
            [
                VaultValidator(public_key=pub_key_1, block_number=1),
                VaultValidator(public_key=pub_key_2, block_number=2),
            ]
        )

        # max_balance=64, balance=40, pending=10 → effective=50, capacity=14
        # vault_assets=30 > capacity=14, so 14 goes to pub_key_1
        # remaining 16 (>= min_deposit 10) goes to pub_key_2 (balance=32, capacity=32)
        consensus_balance_1 = ether_to_gwei(40)
        consensus_balance_2 = ether_to_gwei(32)
        pending_amount = ether_to_gwei(10)

        consensus_validators_data = [
            {
                'index': '1',
                'balance': str(consensus_balance_1),
                'validator': {
                    'pubkey': pub_key_1[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
            {
                'index': '2',
                'balance': str(consensus_balance_2),
                'validator': {
                    'pubkey': pub_key_2[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
        ]

        mock_consensus = AsyncMock()
        mock_consensus.get_validators_by_ids.return_value = {'data': consensus_validators_data}
        mock_consensus.get_pending_deposits.return_value = [
            {
                'pubkey': pub_key_1,
                'amount': str(pending_amount),
                'withdrawal_credentials': compounding_creds,
            },
        ]

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_get_latest_vault_v2_validator_public_keys(),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(HexStr('0xabc')) as mock_fund,
        ):
            vault_assets = ether_to_gwei(30)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_called_once()
        # pub_key_1: capacity = 64 - (40 + 10) = 14
        # pub_key_2: gets remaining 30 - 14 = 16
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key_1: ether_to_gwei(14),
            pub_key_2: ether_to_gwei(16),
        }
        assert result == Gwei(0)

    async def test_fetch_funding_skips_non_compounding_pending_deposit(
        self, vault_validator_crud, compounding_creds
    ):
        """Pending deposit with non-0x02 withdrawal credentials is not added to the balance."""
        pub_key = faker.validator_public_key()
        non_compounding_creds = '0x01' + compounding_creds[4:]

        vault_validator_crud.save_vault_validators(
            [VaultValidator(public_key=pub_key, block_number=1)]
        )

        consensus_validators_data = [
            {
                'index': '1',
                'balance': str(ether_to_gwei(40)),
                'validator': {
                    'pubkey': pub_key[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
        ]

        mock_consensus = AsyncMock()
        mock_consensus.get_validators_by_ids.return_value = {'data': consensus_validators_data}
        mock_consensus.get_pending_deposits.return_value = [
            {
                'pubkey': pub_key,
                'amount': str(ether_to_gwei(10)),
                'withdrawal_credentials': non_compounding_creds,
            },
        ]

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_get_latest_vault_v2_validator_public_keys(),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(HexStr('0xabc')) as mock_fund,
        ):
            vault_assets = ether_to_gwei(24)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_called_once()
        # Deposit skipped, so balance stays 40 → capacity = 64 - 40 = 24
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key: ether_to_gwei(24),
        }
        assert result == Gwei(0)

    @pytest.mark.parametrize(
        'exiting_status',
        [ValidatorStatus.ACTIVE_EXITING, ValidatorStatus.ACTIVE_SLASHED],
    )
    async def test_fetch_funding_skips_pending_deposit_for_exiting_validator(
        self, vault_validator_crud, compounding_creds, exiting_status
    ):
        """Pending deposit for an exiting/slashed validator is not added back into the balances."""
        pub_key_active = faker.validator_public_key()
        pub_key_exiting = faker.validator_public_key()

        vault_validator_crud.save_vault_validators(
            [
                VaultValidator(public_key=pub_key_active, block_number=1),
                VaultValidator(public_key=pub_key_exiting, block_number=2),
            ]
        )

        consensus_validators_data = [
            {
                'index': '1',
                'balance': str(ether_to_gwei(40)),
                'validator': {
                    'pubkey': pub_key_active[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
            {
                'index': '2',
                'balance': str(ether_to_gwei(32)),
                'validator': {
                    'pubkey': pub_key_exiting[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': exiting_status.value,
            },
        ]

        mock_consensus = AsyncMock()
        mock_consensus.get_validators_by_ids.return_value = {'data': consensus_validators_data}
        mock_consensus.get_pending_deposits.return_value = [
            {
                'pubkey': pub_key_exiting,
                'amount': str(ether_to_gwei(10)),
                'withdrawal_credentials': compounding_creds,
            },
        ]

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_get_latest_vault_v2_validator_public_keys(),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(HexStr('0xabc')) as mock_fund,
        ):
            vault_assets = ether_to_gwei(40)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_called_once()
        # Exiting validator and its pending deposit are excluded, so only the active
        # validator is funded (capacity = 64 - 40 = 24) and the remaining 16 stays unspent.
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key_active: ether_to_gwei(24),
        }
        assert result == ether_to_gwei(16)

    async def test_fetch_funding_pending_deposit_for_new_validator(
        self, vault_validator_crud, compounding_creds
    ):
        """Pending deposit for a validator not yet on the beacon chain creates its balance."""
        pub_key = faker.validator_public_key()

        vault_validator_crud.save_vault_validators(
            [VaultValidator(public_key=pub_key, block_number=1)]
        )

        mock_consensus = AsyncMock()
        # Validator is not present in the consensus state yet
        mock_consensus.get_validators_by_ids.return_value = {'data': []}
        mock_consensus.get_pending_deposits.return_value = [
            {
                'pubkey': pub_key,
                'amount': str(ether_to_gwei(32)),
                'withdrawal_credentials': compounding_creds,
            },
        ]

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_get_latest_vault_v2_validator_public_keys(),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(HexStr('0xabc')) as mock_fund,
        ):
            vault_assets = ether_to_gwei(32)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_called_once()
        # Balance comes solely from the pending deposit → capacity = 64 - 32 = 32
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key: ether_to_gwei(32),
        }
        assert result == Gwei(0)

    async def test_fetch_funding_skips_v1_pending_deposit_for_cl_absent_key(
        self, vault_validator_crud, compounding_creds
    ):
        """A CL-absent key whose only pending deposit is 0x01 (V1) is not funded, even
        though a sibling compounding CL validator in the same vault is fundable normally.
        Regression test: previously such a key was seeded at balance 0 and treated as
        having full compounding capacity, causing fundValidators to revert with
        CannotTopUpV1Validators."""
        pub_key_active = faker.validator_public_key()
        pub_key_v1_pending = faker.validator_public_key()
        v1_creds = '0x01' + compounding_creds[4:]

        vault_validator_crud.save_vault_validators(
            [
                VaultValidator(public_key=pub_key_active, block_number=1),
                VaultValidator(public_key=pub_key_v1_pending, block_number=2),
            ]
        )

        consensus_validators_data = [
            {
                'index': '1',
                'balance': str(ether_to_gwei(40)),
                'validator': {
                    'pubkey': pub_key_active[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
        ]

        mock_consensus = AsyncMock()
        # pub_key_v1_pending is not present in the consensus state yet
        mock_consensus.get_validators_by_ids.return_value = {'data': consensus_validators_data}
        mock_consensus.get_pending_deposits.return_value = [
            {
                'pubkey': pub_key_v1_pending,
                'amount': str(ether_to_gwei(32)),
                'withdrawal_credentials': v1_creds,
            },
        ]

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_get_latest_vault_v2_validator_public_keys(),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(HexStr('0xabc')) as mock_fund,
        ):
            vault_assets = ether_to_gwei(100)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_called_once()
        # Only the active compounding validator is funded (capacity = 64 - 40 = 24);
        # the V1-queued key gets nothing.
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key_active: ether_to_gwei(24),
        }
        assert result == ether_to_gwei(76)

    async def test_fetch_funding_excludes_cl_absent_key_without_pending_deposit(
        self, vault_validator_crud, compounding_creds
    ):
        """A DB key absent from the CL set with no pending deposits at all is excluded
        from funding this cycle. It becomes fundable again once it either appears on
        the CL as an active compounding validator, or gets a 0x02 pending deposit."""
        pub_key = faker.validator_public_key()

        vault_validator_crud.save_vault_validators(
            [VaultValidator(public_key=pub_key, block_number=1)]
        )

        mock_consensus = AsyncMock()
        mock_consensus.get_validators_by_ids.return_value = {'data': []}
        mock_consensus.get_pending_deposits.return_value = []

        with (
            self.patch_get_latest_vault_v2_validator_public_keys(),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(None) as mock_fund,
        ):
            vault_assets = ether_to_gwei(100)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_not_called()
        assert result == vault_assets

    async def test_fetch_funding_excludes_non_compounding(
        self, vault_validator_crud, compounding_creds
    ):
        """Non-compounding (0x01) validator is excluded even when vault has excess assets."""
        pub_key_compounding = faker.validator_public_key()
        pub_key_non_compounding = faker.validator_public_key()
        non_compounding_creds = '0x01' + compounding_creds[4:]

        vault_validator_crud.save_vault_validators(
            [
                VaultValidator(public_key=pub_key_compounding, block_number=1),
                VaultValidator(public_key=pub_key_non_compounding, block_number=2),
            ]
        )

        # max_balance=64, compounding balance=40 → capacity=24
        # non-compounding balance=32 but should be excluded
        # vault_assets=40 overwhelms compounding capacity (24),
        # but remaining 16 must NOT go to the non-compounding validator
        consensus_validators_data = [
            {
                'index': '1',
                'balance': str(ether_to_gwei(40)),
                'validator': {
                    'pubkey': pub_key_compounding[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
            {
                'index': '2',
                'balance': str(ether_to_gwei(32)),
                'validator': {
                    'pubkey': pub_key_non_compounding[2:],
                    'withdrawal_credentials': non_compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
        ]

        mock_consensus = AsyncMock()
        mock_consensus.get_validators_by_ids.return_value = {'data': consensus_validators_data}
        mock_consensus.get_pending_deposits.return_value = []

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_get_latest_vault_v2_validator_public_keys(),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(HexStr('0xabc')) as mock_fund,
        ):
            vault_assets = ether_to_gwei(40)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_called_once()
        # Only compounding validator funded, capped at capacity = 64 - 40 = 24
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key_compounding: ether_to_gwei(24),
        }
        # 40 - 24 = 16
        assert result == ether_to_gwei(16)

    @pytest.mark.usefixtures('vault_validator_crud')
    async def test_fetch_funding_includes_non_finalized_keys(self, compounding_creds):
        """fetch_funding_validators_balances includes non-finalized V2 validator keys."""
        pub_key = faker.validator_public_key()

        # No vault validators in DB — key comes from non-finalized V2 events
        consensus_validators_data = [
            {
                'index': '1',
                'balance': str(ether_to_gwei(32)),
                'validator': {
                    'pubkey': pub_key[2:],
                    'withdrawal_credentials': compounding_creds,
                    'activation_epoch': '0',
                },
                'status': ValidatorStatus.ACTIVE_ONGOING.value,
            },
        ]

        mock_consensus = AsyncMock()
        mock_consensus.get_validators_by_ids.return_value = {'data': consensus_validators_data}
        mock_consensus.get_pending_deposits.return_value = []

        with (
            self.patch_get_latest_vault_v2_validator_public_keys({pub_key}),
            self.patch_chain_head_and_consolidations(),
            patch_consensus_client(mock_consensus),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(HexStr('0xabc')) as mock_fund,
        ):

            vault_assets = ether_to_gwei(100)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        mock_fund.assert_called_once()
        assert dict(mock_fund.call_args[1]['validator_fundings']) == {
            pub_key: ether_to_gwei(100),
        }
        assert result == Gwei(0)

    @pytest.mark.usefixtures('fake_settings')
    async def test_funding_batching(self):
        """3 validators are funded in 2 batches when VALIDATORS_FUNDING_BATCH_SIZE=2."""
        pub_key_1 = faker.validator_public_key()
        pub_key_2 = faker.validator_public_key()
        pub_key_3 = faker.validator_public_key()
        tx_hash = HexStr('0xabc')

        with (
            patch_max_validator_balance(ether_to_gwei(64)),
            self.patch_funding_validators_balances(
                {
                    pub_key_1: ether_to_gwei(32),
                    pub_key_2: ether_to_gwei(33),
                    pub_key_3: ether_to_gwei(34),
                }
            ),
            self.patch_is_funding_interval_passed(True),
            self.patch_fund_validators_chunk(tx_hash) as mock_fund,
            patch('src.validators.tasks.VALIDATORS_FUNDING_BATCH_SIZE', 2),
        ):
            vault_assets = ether_to_gwei(100)
            result = await self.subtask.process_funding(
                vault_assets=vault_assets, harvest_params=None
            )

        # 3 validators split into 2 batches: [2, 1]
        assert mock_fund.call_count == 2

        batch_1 = dict(mock_fund.call_args_list[0][1]['validator_fundings'])
        batch_2 = dict(mock_fund.call_args_list[1][1]['validator_fundings'])
        assert len(batch_1) == 2
        assert len(batch_2) == 1

        # Funding sorts by balance descending: pub_key_3 (34), pub_key_2 (33), pub_key_1 (32)
        # max_balance=64, so capacity = 64 - balance: 30, 31, 32
        assert batch_1 == {pub_key_3: ether_to_gwei(30), pub_key_2: ether_to_gwei(31)}
        assert batch_2 == {pub_key_1: ether_to_gwei(32)}
        # 100 - 30 - 31 - 32 = 7
        assert result == ether_to_gwei(7)


@pytest.mark.usefixtures('fake_settings')
class TestWaitForTransactionBlock:
    """The next cycle must not read vault assets at a chain head that precedes the
    transaction, otherwise it tries to spend the same assets again."""

    @pytest.mark.parametrize(('tx_hash', 'waits'), [(HexStr('0xabc'), True), (None, False)])
    async def test_funding(self, tx_hash: HexStr | None, waits: bool):
        with (
            self.patch_chain(tx_block=101) as mock_wait,
            patch('src.validators.tasks.tx_fund_validators', new=AsyncMock(return_value=tx_hash)),
        ):
            result = await fund_validators_chunk(
                validator_fundings=[(faker.validator_public_key(), ether_to_gwei(1))],
                harvest_params=None,
            )

        assert result == tx_hash
        self.check_wait(mock_wait, waits)

    @pytest.mark.parametrize(('tx_hash', 'waits'), [(HexStr('0xabc'), True), (None, False)])
    async def test_registration(self, tx_hash: HexStr | None, waits: bool):
        validator = Validator(
            public_key=faker.validator_public_key(),
            deposit_signature=HexStr('0x'),
            amount=ether_to_gwei(32),
        )
        module = 'src.validators.tasks'
        with (
            self.patch_chain(tx_block=101) as mock_wait,
            patch(f'{module}.is_validator_approvals_blocked', return_value=False),
            patch(
                f'{module}.get_protocol_config',
                new=AsyncMock(return_value=Mock(validators_approval_batch_limit=10)),
            ),
            patch(
                f'{module}.validators_registry_contract',
                Mock(get_registry_root=AsyncMock(return_value=HexStr('0x'))),
            ),
            patch(
                f'{module}.get_validators_for_registration',
                new=AsyncMock(return_value=[validator]),
            ),
            patch(f'{module}.get_validators_manager_signature', return_value=HexStr('0x')),
            patch(f'{module}.check_gas_price', new=AsyncMock(return_value=True)),
            patch(
                f'{module}.poll_validation_approval', new=AsyncMock(return_value=(Mock(), Mock()))
            ),
            patch(
                f'{module}.validate_index_and_register_validators',
                new=AsyncMock(return_value=tx_hash),
            ),
        ):
            result = await register_new_validators(
                vault_assets=ether_to_gwei(32), harvest_params=None, keystore=None
            )

        assert result == tx_hash
        self.check_wait(mock_wait, waits)

    @staticmethod
    @contextmanager
    def patch_chain(tx_block: int):
        get_transaction = AsyncMock(return_value={'blockNumber': tx_block})
        with (
            patch(
                'src.validators.tasks.execution_client',
                Mock(eth=Mock(get_transaction=get_transaction)),
            ),
            patch(
                'src.validators.tasks.wait_for_chain_latest_head', new_callable=AsyncMock
            ) as mock_wait,
        ):
            yield mock_wait

    @staticmethod
    def check_wait(mock_wait: AsyncMock, waits: bool):
        if waits:
            mock_wait.assert_awaited_once_with(101)
        else:
            mock_wait.assert_not_awaited()


@pytest.mark.usefixtures('fake_settings')
class TestGetVaultAssets:
    async def test_no_redemption_assets(self):
        withdrawable = Web3.to_wei(100, 'ether')
        with self.mock_assets(withdrawable_assets=Wei(withdrawable)):
            result = await get_vault_assets(harvest_params=None, block_number=BlockNumber(100))
        assert result == ether_to_gwei(100)

    async def test_redemption_assets_reduce_vault_assets(self):
        withdrawable = Web3.to_wei(100, 'ether')
        redemption = Web3.to_wei(30, 'ether')
        with self.mock_assets(
            withdrawable_assets=Wei(withdrawable), redemption_assets=Wei(redemption)
        ):
            result = await get_vault_assets(harvest_params=None, block_number=BlockNumber(100))
        assert result == ether_to_gwei(70)

    async def test_over_reservation_clamped_to_zero(self):
        withdrawable = Web3.to_wei(10, 'ether')
        redemption = Web3.to_wei(50, 'ether')
        with self.mock_assets(
            withdrawable_assets=Wei(withdrawable), redemption_assets=Wei(redemption)
        ):
            result = await get_vault_assets(harvest_params=None, block_number=BlockNumber(100))
        assert result == Gwei(0)

    async def test_gnosis_conversion_applied_after_subtraction(self):
        withdrawable = Web3.to_wei(100, 'ether')
        redemption = Web3.to_wei(40, 'ether')
        # convert_to_mgno doubles the value (mock a 2x rate for simplicity)
        with (
            self.mock_assets(
                withdrawable_assets=Wei(withdrawable), redemption_assets=Wei(redemption)
            ),
            patch('src.validators.tasks.settings') as mock_settings,
            patch(
                'src.validators.tasks.convert_to_mgno',
                side_effect=lambda x: Wei(x * 2),
            ),
        ):
            mock_settings.network = 'gnosis'
            mock_settings.vault = settings.vault
            result = await get_vault_assets(harvest_params=None, block_number=BlockNumber(100))
        # 100 - 40 = 60 ETH → converted → 120 ETH → in Gwei
        assert result == ether_to_gwei(120)

    @staticmethod
    @contextmanager
    def mock_assets(withdrawable_assets: Wei, redemption_assets: Wei = Wei(0)):
        with (
            patch(
                'src.validators.tasks.get_withdrawable_assets',
                new=AsyncMock(return_value=withdrawable_assets),
            ),
            patch(
                'src.validators.tasks.get_redemption_assets',
                new=AsyncMock(return_value=redemption_assets),
            ),
        ):
            yield


class TestParseVaultValidatorsDump:
    def test_filters_by_vault(self, fake_settings):
        other_vault = faker.eth_address()
        ours = [faker.validator_public_key() for _ in range(2)]
        theirs = faker.validator_public_key()
        data = (
            _dump_record(10, settings.vault, ours[0])
            + _dump_record(11, other_vault, theirs)
            + _dump_record(12, settings.vault, ours[1])
        )

        validators = _parse_vault_validators_dump(data, settings.vault, BlockNumber(100))

        assert validators == [
            VaultValidator(public_key=ours[0], block_number=BlockNumber(10)),
            VaultValidator(public_key=ours[1], block_number=BlockNumber(12)),
        ]

    def test_accepts_lowercase_vault(self, fake_settings):
        public_key = faker.validator_public_key()
        data = _dump_record(10, settings.vault.lower(), public_key)

        validators = _parse_vault_validators_dump(data, settings.vault, BlockNumber(100))

        assert validators == [VaultValidator(public_key=public_key, block_number=BlockNumber(10))]

    def test_empty_dump(self, fake_settings):
        with pytest.raises(ValueError, match='Malformed vault validators dump'):
            _parse_vault_validators_dump(b'', settings.vault, BlockNumber(100))

    def test_truncated_record(self, fake_settings):
        data = _dump_record(10, settings.vault, faker.validator_public_key())

        with pytest.raises(ValueError, match='Malformed vault validators dump'):
            _parse_vault_validators_dump(data[:-1], settings.vault, BlockNumber(100))

    def test_unsorted_records(self, fake_settings):
        data = _dump_record(12, settings.vault, faker.validator_public_key()) + _dump_record(
            10, settings.vault, faker.validator_public_key()
        )

        with pytest.raises(ValueError, match='not sorted by block number'):
            _parse_vault_validators_dump(data, settings.vault, BlockNumber(100))

    def test_block_above_last_block(self, fake_settings):
        data = _dump_record(101, settings.vault, faker.validator_public_key())

        with pytest.raises(ValueError, match='above its last block'):
            _parse_vault_validators_dump(data, settings.vault, BlockNumber(100))


class TestLoadVaultValidators:
    async def test_seeds_validators_and_checkpoint(self, checkpoint_crud, vault_validator_crud):
        public_key = faker.validator_public_key()
        data = _dump_record(3_400_000, settings.vault, public_key)

        with patch_vault_validators_dump(data):
            await load_vault_validators()

        assert VaultValidatorCrud().get_vault_validators() == [
            VaultValidator(public_key=public_key, block_number=BlockNumber(3_400_000))
        ]
        assert CheckpointCrud().get_validators_checkpoint() == BlockNumber(3_500_000)

    async def test_skips_when_checkpoint_exists(self, checkpoint_crud, vault_validator_crud):
        checkpoint_crud.update_validators_checkpoint(BlockNumber(3_400_000))
        data = _dump_record(3_000_000, settings.vault, faker.validator_public_key())

        with patch_vault_validators_dump(data) as fetch_mock:
            await load_vault_validators()

        fetch_mock.assert_not_awaited()
        assert VaultValidatorCrud().get_vault_validators() == []
        assert CheckpointCrud().get_validators_checkpoint() == BlockNumber(3_400_000)

    async def test_skips_without_ipfs_hash(self, checkpoint_crud, vault_validator_crud):
        with (
            patch.object(settings.network_config.CHECKPOINTS, 'VAULT_VALIDATORS_IPFS_HASH', ''),
            patch('src.validators.tasks.fetch_ipfs_dump', AsyncMock()) as fetch_mock,
        ):
            await load_vault_validators()

        fetch_mock.assert_not_awaited()
        assert CheckpointCrud().get_validators_checkpoint() is None

    async def test_logs_when_vault_has_no_validators(
        self, checkpoint_crud, vault_validator_crud, caplog
    ):
        data = _dump_record(3_400_000, faker.eth_address(), faker.validator_public_key())

        with (
            caplog.at_level(logging.INFO, logger='src.validators.tasks'),
            patch_vault_validators_dump(data),
        ):
            await load_vault_validators()

        assert 'has no validators for vault' in caplog.text
        assert 'Loaded' not in caplog.text
        assert VaultValidatorCrud().get_vault_validators() == []
        assert CheckpointCrud().get_validators_checkpoint() == BlockNumber(3_500_000)


@pytest.mark.usefixtures('fake_settings')
class TestFetchVaultValidatorsPublicKeys:
    async def test_dump_and_events(self):
        dump_key = faker.validator_public_key()
        event_key = faker.validator_public_key()
        data = _dump_record(3_400_000, settings.vault, dump_key) + _dump_record(
            3_450_000, faker.eth_address(), faker.validator_public_key()
        )

        with (
            patch_vault_validators_dump(data),
            patch.object(settings, 'vault_first_block', BlockNumber(3_000_000)),
            patch(
                'src.validators.tasks.VaultContract.get_registered_validators_public_keys',
                AsyncMock(return_value=[event_key]),
            ) as events_mock,
        ):
            public_keys = await fetch_vault_validators_public_keys(
                vault=settings.vault, to_block=BlockNumber(3_600_000)
            )

        assert public_keys == [dump_key, event_key]
        events_mock.assert_awaited_once_with(
            from_block=BlockNumber(3_500_001), to_block=BlockNumber(3_600_000)
        )

    async def test_vault_created_after_dump(self):
        event_key = faker.validator_public_key()

        with (
            patch_vault_validators_dump(b'') as fetch_mock,
            patch.object(settings, 'vault_first_block', BlockNumber(3_550_000)),
            patch(
                'src.validators.tasks.VaultContract.get_registered_validators_public_keys',
                AsyncMock(return_value=[event_key]),
            ) as events_mock,
        ):
            public_keys = await fetch_vault_validators_public_keys(
                vault=settings.vault, to_block=BlockNumber(3_600_000)
            )

        assert public_keys == [event_key]
        fetch_mock.assert_not_awaited()
        events_mock.assert_awaited_once_with(
            from_block=BlockNumber(3_550_000), to_block=BlockNumber(3_600_000)
        )


def _dump_record(block_number: int, vault: str, public_key: HexStr) -> bytes:
    return (
        block_number.to_bytes(4, 'big')
        + Web3.to_bytes(hexstr=vault)
        + Web3.to_bytes(hexstr=public_key)
    )


@contextmanager
def patch_vault_validators_dump(data: bytes, last_block: int = 3_500_000):
    with (
        patch.object(
            settings.network_config.CHECKPOINTS, 'VAULT_VALIDATORS_IPFS_HASH', 'bafyvaultvalidators'
        ),
        patch.object(
            settings.network_config.CHECKPOINTS,
            'VAULT_VALIDATORS_LAST_BLOCK',
            BlockNumber(last_block),
        ),
        patch('src.validators.tasks.fetch_ipfs_dump', AsyncMock(return_value=data)) as fetch_mock,
    ):
        yield fetch_mock
