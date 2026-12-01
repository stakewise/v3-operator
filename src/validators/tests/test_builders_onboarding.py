import logging
from contextlib import contextmanager
from typing import Iterator
from unittest import mock
from unittest.mock import AsyncMock, MagicMock

import pytest
from eth_typing import BlockNumber
from web3.types import Gwei

from src.validators.builders_onboarding import (
    BUILDER_DEPOSITS_FILTER_APPLIED,
    get_validators_start_index,
    is_validator_approvals_blocked,
    mark_fresh_network_validators,
)
from src.validators.database import CheckpointCrud
from src.validators.exceptions import ValidatorIndexUnknownError
from src.validators.tasks import register_new_validators
from src.validators.tests.factories import (
    FORK_EPOCH,
    FORK_SLOT,
    create_deposit_event,
    patch_block_slot,
    patch_deposit_signature,
    patch_tail_events,
    save_builder_deposit,
    save_network_validator,
)

pytestmark = pytest.mark.usefixtures('validators_db')


class TestFilterMarker:
    def test_marked_when_database_is_empty(self):
        mark_fresh_network_validators()

        assert _filter_marker() == BUILDER_DEPOSITS_FILTER_APPLIED

    def test_not_marked_when_validators_exist(self):
        save_network_validator(BlockNumber(1))

        mark_fresh_network_validators()

        assert _filter_marker() is None

    def test_marker_is_not_dropped_by_later_validators(self):
        mark_fresh_network_validators()
        save_network_validator(BlockNumber(1))

        mark_fresh_network_validators()

        assert _filter_marker() == BUILDER_DEPOSITS_FILTER_APPLIED


@pytest.mark.usefixtures('fork_epoch')
class TestIsValidatorApprovalsBlocked:
    def test_not_blocked_before_fork(self):
        with _patch_current_slot(FORK_SLOT - 1):
            assert not is_validator_approvals_blocked()

    def test_blocked_by_saved_builder_deposit(self):
        save_builder_deposit(BlockNumber(10))

        with _patch_current_slot(FORK_SLOT - 1):
            assert is_validator_approvals_blocked()

    def test_blocked_after_fork_until_resolved(self):
        with _patch_current_slot(FORK_SLOT):
            assert is_validator_approvals_blocked()

            CheckpointCrud().update_checkpoint(
                CheckpointCrud.CHECKPOINT_BUILDERS_ONBOARDING, FORK_EPOCH
            )
            assert not is_validator_approvals_blocked()


@pytest.mark.usefixtures('fork_epoch')
class TestGetValidatorsStartIndex:
    async def test_counts_tail_validators(self):
        save_network_validator(BlockNumber(5))
        event = create_deposit_event(withdrawal_credentials_prefix=b'\x01')

        with _patch_current_slot(FORK_SLOT - 1), patch_deposit_signature(), patch_tail_events(
            [event]
        ):
            assert await get_validators_start_index() == 2

    async def test_raises_for_unsaved_builder_deposit(self):
        event = create_deposit_event(withdrawal_credentials_prefix=b'\xb0')

        with _patch_current_slot(FORK_SLOT - 1), patch_deposit_signature(), patch_block_slot(
            lambda _: FORK_SLOT - 1
        ), patch_tail_events([event]), pytest.raises(ValidatorIndexUnknownError):
            await get_validators_start_index()

    async def test_raises_while_blocked(self):
        with _patch_current_slot(FORK_SLOT), patch_tail_events([]) as events_mock, pytest.raises(
            ValidatorIndexUnknownError
        ):
            await get_validators_start_index()

        # One log request for both checks
        events_mock.assert_awaited_once()

    async def test_post_fork_builder_credentials_do_not_block(self):
        CheckpointCrud().update_checkpoint(
            CheckpointCrud.CHECKPOINT_BUILDERS_ONBOARDING, FORK_EPOCH
        )
        event = create_deposit_event(withdrawal_credentials_prefix=b'\xb0')

        with _patch_current_slot(FORK_SLOT + 10), patch_deposit_signature(), patch_block_slot(
            lambda _: FORK_SLOT + 1
        ), patch_tail_events([event]):
            assert await get_validators_start_index() == 1


class TestGlamsterdamNotScheduled:
    def test_not_blocked_without_builder_deposits(self):
        assert not is_validator_approvals_blocked()

    async def test_start_index_is_the_validators_count(self):
        save_network_validator(BlockNumber(1))
        save_network_validator(BlockNumber(2))

        with patch_tail_events([]):
            assert await get_validators_start_index() == 2


@pytest.mark.usefixtures('fork_epoch')
class TestRegistrationGuard:
    async def test_register_new_validators_skipped_while_blocked(self, caplog):
        with mock.patch(
            'src.validators.tasks.is_validator_approvals_blocked', return_value=True
        ), mock.patch(
            'src.validators.tasks.get_protocol_config'
        ) as protocol_config_mock, caplog.at_level(
            logging.WARNING
        ):
            result = await register_new_validators(
                vault_assets=Gwei(100 * 10**9), harvest_params=None, keystore=None, relayer=None
            )

        assert result is None
        protocol_config_mock.assert_not_called()
        assert len(caplog.records) == 1

    async def test_blocked_operator_without_balance_logs_nothing(self, caplog):
        with mock.patch(
            'src.validators.tasks.is_validator_approvals_blocked', return_value=True
        ), caplog.at_level(logging.WARNING):
            result = await register_new_validators(
                vault_assets=Gwei(0), harvest_params=None, keystore=None, relayer=None
            )

        assert result is None
        assert not caplog.records

    async def test_unknown_index_skips_the_cycle(self, caplog):
        with mock.patch(
            'src.validators.tasks._register_new_validators', side_effect=ValidatorIndexUnknownError
        ), caplog.at_level(logging.WARNING):
            result = await register_new_validators(
                vault_assets=Gwei(100 * 10**9), harvest_params=None, keystore=None, relayer=None
            )

        assert result is None
        assert len(caplog.records) == 1

    async def test_unknown_index_in_approval_polling_sends_no_transaction(self, caplog):
        with _patch_current_slot(FORK_SLOT - 1), mock.patch(
            'src.validators.tasks.get_protocol_config'
        ) as tasks_protocol_config_mock, mock.patch(
            'src.validators.oracles.get_protocol_config'
        ) as oracles_protocol_config_mock, mock.patch(
            'src.validators.tasks.validators_registry_contract.get_registry_root',
            return_value='0x01',
        ), mock.patch(
            'src.validators.tasks.get_validators_for_registration',
            return_value=[MagicMock()],
        ), mock.patch(
            'src.validators.tasks.get_validators_manager_signature', return_value='0x'
        ), mock.patch(
            'src.validators.tasks.check_gas_price', return_value=True
        ), mock.patch(
            'src.validators.oracles.create_approval_request',
            side_effect=ValidatorIndexUnknownError,
        ), mock.patch(
            'src.validators.tasks.tx_register_validators', new_callable=AsyncMock
        ) as register_mock, caplog.at_level(
            logging.WARNING
        ):
            tasks_protocol_config_mock.return_value.validators_approval_batch_limit = 10
            oracles_protocol_config_mock.return_value.signature_validity_period = 60

            result = await register_new_validators(
                vault_assets=Gwei(100 * 10**9), harvest_params=None, keystore=None, relayer=None
            )

        assert result is None
        register_mock.assert_not_called()
        assert len(caplog.records) == 1


def _filter_marker() -> int | None:
    return CheckpointCrud().get_checkpoint(CheckpointCrud.CHECKPOINT_BUILDER_DEPOSITS_FILTER)


@contextmanager
def _patch_current_slot(slot: int) -> Iterator[None]:
    with mock.patch(
        'src.validators.builders_onboarding.calc_slot_by_block_timestamp', return_value=slot
    ):
        yield
