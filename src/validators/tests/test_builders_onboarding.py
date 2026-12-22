from contextlib import contextmanager
from typing import Iterator, Sequence
from unittest import mock

import aiohttp
import pytest
from eth_typing import BlockNumber, HexStr
from sw_utils.tests import faker
from sw_utils.typings import ChainHead
from web3.types import Timestamp

from src.config.settings import settings
from src.validators.builders_onboarding import (
    get_validators_start_index,
    is_validator_approvals_blocked,
    resolve_builders_onboarding,
)
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
)
from src.validators.exceptions import ValidatorIndexUnknownError
from src.validators.tasks import process_validators
from src.validators.tests.factories import GLAMSTERDAM_EPOCH
from src.validators.typings import BuilderDeposit, NetworkValidator

MODULE = 'src.validators.builders_onboarding'
CHAIN_HEAD_BLOCK = BlockNumber(1000)
FORK_FIRST_BLOCK = BlockNumber(901)

pytestmark = pytest.mark.usefixtures('validators_db', 'glamsterdam_epoch')


class TestIsValidatorApprovalsBlocked:
    def test_before_fork(self):
        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1):
            assert not is_validator_approvals_blocked()

    def test_before_fork_with_builder_deposits(self):
        _save_builder_deposit()
        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1):
            assert is_validator_approvals_blocked()

    def test_after_fork_not_resolved(self):
        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT):
            assert is_validator_approvals_blocked()

    def test_after_fork_resolved(self):
        _set_resolved()
        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT):
            assert not is_validator_approvals_blocked()


class TestGetValidatorsStartIndex:
    async def test_blocked(self):
        _save_builder_deposit()
        with pytest.raises(ValidatorIndexUnknownError):
            await get_validators_start_index()

    async def test_unsaved_builder_deposits(self):
        latest = ({faker.validator_public_key()}, [BuilderDeposit(HexStr('0x01'), BlockNumber(1))])
        with (
            _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1),
            mock.patch(f'{MODULE}.get_latest_deposits', return_value=latest),
        ):
            with pytest.raises(ValidatorIndexUnknownError):
                await get_validators_start_index()

    async def test_index(self):
        _save_network_validator()
        _save_network_validator()
        latest = ({faker.validator_public_key()}, [])
        with (
            _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1),
            mock.patch(f'{MODULE}.get_latest_deposits', return_value=latest),
        ):
            assert await get_validators_start_index() == 3


class TestResolveBuildersOnboarding:
    async def test_before_fork(self):
        with mock.patch(f'{MODULE}.consensus_client') as consensus_client:
            await resolve_builders_onboarding(
                _chain_head(settings.network_config.GLAMSTERDAM_SLOT - 1)
            )
        consensus_client.get_builders.assert_not_called()
        assert _onboarding_checkpoint() is None

    async def test_waits_for_network_validators_scan(self):
        _set_scanned(BlockNumber(CHAIN_HEAD_BLOCK - 1))
        with mock.patch(f'{MODULE}.consensus_client') as consensus_client:
            await resolve_builders_onboarding(_chain_head())
        consensus_client.get_builders.assert_not_called()
        assert _onboarding_checkpoint() is None

    async def test_already_resolved(self):
        _set_scanned()
        _set_resolved()
        with mock.patch(f'{MODULE}.consensus_client') as consensus_client:
            await resolve_builders_onboarding(_chain_head())
        consensus_client.get_builders.assert_not_called()

    async def test_resolves(self):
        _set_scanned()
        # builder deposit that the consensus layer processed as a validator before the fork
        became_validator = _save_builder_deposit(block_number=20)
        # builder deposit that was onboarded as a builder at the fork
        became_builder = _save_builder_deposit(block_number=21)
        # saved as a validator by an older operator version, onboarded as a builder
        old_builder = _save_network_validator(block_number=22)
        # onboarded as a builder, but also became a validator
        builder_and_validator = _save_network_validator(block_number=23)
        regular = _save_network_validator(block_number=24)

        builders = [
            {'builder': {'pubkey': public_key}}
            for public_key in (became_builder, old_builder, builder_and_validator)
        ]

        async def get_validators_by_ids(validator_ids, state_id):
            assert state_id == str(_chain_head_slot())
            validators = {became_validator, builder_and_validator, regular}
            return _validators_response([v for v in validator_ids if v in validators])

        with (
            mock.patch(f'{MODULE}.consensus_client') as consensus_client,
            mock.patch(f'{MODULE}.validators_registry_contract') as registry,
        ):
            consensus_client.get_builders = mock.AsyncMock(return_value=builders)
            consensus_client.get_validators_by_ids = get_validators_by_ids
            consensus_client.get_pending_deposits = mock.AsyncMock(return_value=[])
            registry.get_deposit_events = mock.AsyncMock(return_value=[])
            with mock.patch(
                f'{MODULE}._get_glamsterdam_first_block_number', return_value=FORK_FIRST_BLOCK
            ):
                await resolve_builders_onboarding(_chain_head())

        consensus_client.get_builders.assert_awaited_once_with(
            state_id=str(settings.network_config.GLAMSTERDAM_SLOT)
        )
        registry.get_deposit_events.assert_awaited_once_with(
            from_block=FORK_FIRST_BLOCK, to_block=CHAIN_HEAD_BLOCK
        )
        network_validators = NetworkValidatorCrud().get_registered_public_keys(
            [became_validator, became_builder, old_builder, builder_and_validator, regular]
        )
        assert network_validators == {became_validator, builder_and_validator, regular}
        assert not BuilderDepositCrud().has_builder_deposits()
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH

    async def test_keeps_builder_with_valid_pending_deposit(self):
        _set_scanned()
        public_key = _save_network_validator()
        pending_deposit = {
            'pubkey': public_key,
            'withdrawal_credentials': '0x' + '00' * 32,
            'signature': '0x' + '00' * 96,
            'amount': '32000000000',
        }
        with (
            mock.patch(f'{MODULE}.consensus_client') as consensus_client,
            mock.patch(f'{MODULE}.is_valid_deposit_data_signature', return_value=True),
        ):
            consensus_client.get_builders = mock.AsyncMock(
                return_value=[{'builder': {'pubkey': public_key}}]
            )
            consensus_client.get_validators_by_ids = mock.AsyncMock(
                return_value=_validators_response([])
            )
            consensus_client.get_pending_deposits = mock.AsyncMock(return_value=[pending_deposit])
            await resolve_builders_onboarding(_chain_head())

        assert NetworkValidatorCrud().is_validator_registered(public_key)
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH

    async def test_keeps_builder_with_post_fork_deposit(self):
        _set_scanned()
        deposited = _save_network_validator()
        # its only post-fork deposit is invalid
        invalid_deposited = _save_network_validator()
        events = {
            'valid': NetworkValidator(deposited, FORK_FIRST_BLOCK),
            'invalid': None,
        }
        with (
            _patch_consensus_client(builders=[deposited, invalid_deposited]),
            mock.patch(f'{MODULE}.validators_registry_contract') as registry,
            mock.patch(
                f'{MODULE}._get_glamsterdam_first_block_number', return_value=FORK_FIRST_BLOCK
            ),
            mock.patch(
                f'{MODULE}.process_network_validator_event',
                side_effect=lambda event, _fork_version: events[event],
            ),
        ):
            registry.get_deposit_events = mock.AsyncMock(return_value=list(events))
            await resolve_builders_onboarding(_chain_head())

        assert NetworkValidatorCrud().get_registered_public_keys(
            [deposited, invalid_deposited]
        ) == {deposited}
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH

    @pytest.mark.parametrize('failing_method', ['get_builders', 'get_pending_deposits'])
    async def test_fork_state_unavailable(self, failing_method):
        _set_scanned()
        builder = _save_network_validator()
        _save_builder_deposit()

        with _patch_consensus_client(builders=[builder]) as consensus_client:
            getattr(consensus_client, failing_method).side_effect = aiohttp.ClientResponseError(
                mock.Mock(), (), status=404
            )
            with pytest.raises(aiohttp.ClientResponseError):
                await resolve_builders_onboarding(_chain_head())

        assert NetworkValidatorCrud().is_validator_registered(builder)
        assert BuilderDepositCrud().has_builder_deposits()
        assert _onboarding_checkpoint() is None
        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT):
            assert is_validator_approvals_blocked()

    async def test_rolls_back_when_transaction_fails(self):
        _set_scanned()
        became_validator = _save_builder_deposit()

        with _patch_consensus_client(validators=[became_validator]):
            with (
                mock.patch.object(
                    BuilderDepositCrud, 'delete_all_builder_deposits', side_effect=RuntimeError
                ),
                pytest.raises(RuntimeError),
            ):
                await resolve_builders_onboarding(_chain_head())

            assert not NetworkValidatorCrud().is_validator_registered(became_validator)
            assert BuilderDepositCrud().has_builder_deposits()
            assert _onboarding_checkpoint() is None

            # the next cycle succeeds
            await resolve_builders_onboarding(_chain_head())

        assert NetworkValidatorCrud().is_validator_registered(became_validator)
        assert not BuilderDepositCrud().has_builder_deposits()
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH


async def test_process_validators_skips_when_blocked():
    _save_builder_deposit()
    with (
        mock.patch('src.validators.tasks.get_harvest_params', return_value=None),
        mock.patch('src.validators.tasks.get_validators_count_from_vault_assets', return_value=1),
        mock.patch.object(settings, 'disable_validator_registrations', False),
        mock.patch.object(settings, 'min_validators_registration', 1),
        mock.patch('src.validators.tasks.get_protocol_config') as get_protocol_config,
    ):
        assert await process_validators(keystore=None, deposit_data=None) is None
    get_protocol_config.assert_not_called()


def _onboarding_checkpoint() -> int | None:
    crud = CheckpointCrud()
    return crud.get_checkpoint(crud.CHECKPOINT_BUILDERS_ONBOARDING)


def _chain_head(slot: int | None = None) -> ChainHead:
    slot = slot or _chain_head_slot()
    return ChainHead(
        epoch=slot // 32,
        slot=slot,
        block_number=CHAIN_HEAD_BLOCK,
        consensus_ts=Timestamp(0),
    )


def _chain_head_slot() -> int:
    return settings.network_config.GLAMSTERDAM_SLOT + 10


@contextmanager
def _patch_consensus_client(
    builders: Sequence[HexStr] = (), validators: Sequence[HexStr] = ()
) -> Iterator[mock.MagicMock]:
    """`builders` are in the fork state, `validators` are in the chain head state."""
    with mock.patch(f'{MODULE}.consensus_client') as consensus_client:
        consensus_client.get_builders = mock.AsyncMock(
            return_value=[{'builder': {'pubkey': public_key}} for public_key in builders]
        )
        consensus_client.get_validators_by_ids = mock.AsyncMock(
            return_value=_validators_response(list(validators))
        )
        consensus_client.get_pending_deposits = mock.AsyncMock(return_value=[])
        yield consensus_client


def _patch_current_slot(slot: int):
    return mock.patch(f'{MODULE}.calc_slot_by_block_timestamp', return_value=slot)


def _save_builder_deposit(block_number: int = 10) -> HexStr:
    public_key = faker.validator_public_key()
    BuilderDepositCrud().save_builder_deposits(
        [BuilderDeposit(public_key, BlockNumber(block_number))]
    )
    return public_key


def _save_network_validator(block_number: int = 10) -> HexStr:
    public_key = faker.validator_public_key()
    NetworkValidatorCrud().save_network_validators(
        [NetworkValidator(public_key, BlockNumber(block_number))]
    )
    return public_key


def _set_resolved() -> None:
    CheckpointCrud().update_checkpoint(
        CheckpointCrud.CHECKPOINT_BUILDERS_ONBOARDING, GLAMSTERDAM_EPOCH
    )


def _set_scanned(block_number: BlockNumber = CHAIN_HEAD_BLOCK) -> None:
    CheckpointCrud().update_network_validators_checkpoint(block_number)


def _validators_response(public_keys: list[HexStr]) -> dict:
    return {'data': [{'validator': {'pubkey': public_key}} for public_key in public_keys]}
