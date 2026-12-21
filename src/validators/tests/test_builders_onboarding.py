import logging
from contextlib import contextmanager
from typing import Iterator, NamedTuple
from unittest import mock
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest
from eth_typing import BlockNumber, HexStr
from sw_utils import FAR_FUTURE_EPOCH, ChainHead
from sw_utils.tests import faker
from web3.types import Gwei

from src.common.tests.factories import create_chain_head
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
from src.validators.tasks import register_new_validators
from src.validators.tests.factories import (
    GLAMSTERDAM_EPOCH,
    create_consensus_validator,
    create_deposit_event,
    get_builder_deposit_keys,
    get_public_key,
    patch_block_slot,
    patch_deposit_signature,
    patch_tail_events,
    run_network_validators_processor,
    save_builder_deposit,
    save_network_validator,
)
from src.validators.typings import NetworkValidator

CHAIN_HEAD_BLOCK = BlockNumber(1000)
FORK_BLOCK = BlockNumber(900)

pytestmark = pytest.mark.usefixtures('validators_db')


class _Mocks(NamedTuple):
    consensus: MagicMock
    validators: AsyncMock
    fork_head: AsyncMock


@pytest.fixture
def network_validators_scanned(validators_db) -> None:
    _set_network_validators_checkpoint()


@pytest.mark.usefixtures('glamsterdam_epoch')
class TestWaitsForNetworkValidators:
    @pytest.mark.parametrize('scanned_block', [None, CHAIN_HEAD_BLOCK - 1])
    async def test_waits_for_network_validators(self, scanned_block):
        if scanned_block is not None:
            _set_network_validators_checkpoint(BlockNumber(scanned_block))

        with _patch_onboarding() as mocks:
            await resolve_builders_onboarding(_chain_head())

        mocks.consensus.get_builders.assert_not_called()
        assert _onboarding_checkpoint() is None


@pytest.mark.usefixtures('glamsterdam_epoch', 'network_validators_scanned')
class TestResolveBuildersOnboarding:
    async def test_not_run_before_fork(self):
        _save_builder_deposits(faker.validator_public_key())

        with _patch_onboarding() as mocks:
            await resolve_builders_onboarding(
                _chain_head(slot=settings.network_config.GLAMSTERDAM_SLOT - 1)
            )

        mocks.consensus.get_builders.assert_not_called()
        assert len(get_builder_deposit_keys()) == 1
        assert _onboarding_checkpoint() is None

    async def test_runs_once(self):
        with _patch_onboarding() as mocks:
            await resolve_builders_onboarding(_chain_head())
            await resolve_builders_onboarding(
                _chain_head(slot=settings.network_config.GLAMSTERDAM_SLOT + 1)
            )

        mocks.consensus.get_builders.assert_awaited_once_with(
            state_id=str(settings.network_config.GLAMSTERDAM_SLOT)
        )
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH

    async def test_builder_deposits_resolved(self):
        validator_key = faker.validator_public_key()
        builder_key = faker.validator_public_key()
        _save_builder_deposits(validator_key, builder_key)

        with _patch_onboarding(head_validators=[validator_key]) as mocks:
            await resolve_builders_onboarding(_chain_head())

        # validators are looked up at the chain head
        mocks.validators.assert_awaited_once_with(
            [validator_key, builder_key], slot=str(_chain_head_slot())
        )
        assert NetworkValidatorCrud().get_registered_public_keys([validator_key, builder_key]) == {
            validator_key
        }
        assert not BuilderDepositCrud().has_builder_deposits()
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH

    # pylint: disable-next=too-many-locals
    async def test_removal_rule(self):
        builder_only = faker.validator_public_key()
        invalid_then_valid = faker.validator_public_key()
        builder_and_validator = faker.validator_public_key()
        valid_pending = faker.validator_public_key()
        post_fork_deposit = faker.validator_public_key()
        post_fork_builder = faker.validator_public_key()
        regular_validator = faker.validator_public_key()

        saved_keys = [
            builder_only,
            invalid_then_valid,
            builder_and_validator,
            valid_pending,
            post_fork_deposit,
            regular_validator,
        ]
        for key in saved_keys:
            save_network_validator(BlockNumber(10), key)

        # The first deposit of invalid_then_valid is invalid, the later one is valid
        pending_deposits = [
            _pending_deposit(invalid_then_valid, signature='0x' + '11' * 96),
            _pending_deposit(invalid_then_valid, signature='0x' + '22' * 96),
            _pending_deposit(valid_pending, signature='0x' + '22' * 96),
        ]
        deposit_events = [create_deposit_event(public_key=post_fork_deposit, block_number=950)]

        with (
            _patch_onboarding(
                builders=[
                    builder_only,
                    invalid_then_valid,
                    builder_and_validator,
                    valid_pending,
                    post_fork_deposit,
                    post_fork_builder,
                ],
                pending_deposits=pending_deposits,
                head_validators=[builder_and_validator, regular_validator],
            ) as mocks,
            patch_deposit_signature(
                lambda *args: args[2] == bytes.fromhex('22' * 96),
                target='src.validators.builders_onboarding',
            ),
            patch_deposit_signature(),
            patch_tail_events(deposit_events) as events_mock,
        ):
            await resolve_builders_onboarding(_chain_head())

        # validators are looked up at the chain head
        assert mocks.validators.await_args.kwargs['slot'] == str(_chain_head_slot())
        mocks.fork_head.assert_awaited_once_with(GLAMSTERDAM_EPOCH)
        events_mock.assert_awaited_once_with(from_block=FORK_BLOCK, to_block=CHAIN_HEAD_BLOCK)

        registered = NetworkValidatorCrud().get_registered_public_keys(
            [*saved_keys, post_fork_builder]
        )
        assert registered == {
            invalid_then_valid,
            builder_and_validator,
            valid_pending,
            post_fork_deposit,
            regular_validator,
        }
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH

    @pytest.mark.parametrize('failing_method', ['get_builders', 'get_pending_deposits'])
    async def test_fork_state_unavailable(self, failing_method):
        builder_key = save_network_validator(BlockNumber(10))
        _save_builder_deposits(builder_key)
        validator_count = NetworkValidatorCrud().get_next_validator_index([])

        with _patch_onboarding(builders=[builder_key]) as mocks:
            getattr(mocks.consensus, failing_method).side_effect = aiohttp.ClientResponseError(
                MagicMock(), (), status=404
            )
            with pytest.raises(aiohttp.ClientResponseError):
                await resolve_builders_onboarding(_chain_head())

        assert get_builder_deposit_keys() == [builder_key]
        assert NetworkValidatorCrud().get_next_validator_index([]) == validator_count
        assert _onboarding_checkpoint() is None
        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT):
            assert is_validator_approvals_blocked()

    async def test_builder_deposit_of_saved_network_validator(self):
        public_key = save_network_validator(BlockNumber(10))
        _save_builder_deposits(public_key)

        with _patch_onboarding(head_validators=[public_key]):
            await resolve_builders_onboarding(_chain_head())

        crud = NetworkValidatorCrud()
        assert crud.get_registered_public_keys([public_key]) == {public_key}
        assert crud.get_next_validator_index([]) == 1
        assert not BuilderDepositCrud().has_builder_deposits()
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH

    async def test_idempotent_when_transaction_fails(self):
        validator_key = faker.validator_public_key()
        _save_builder_deposits(validator_key)

        with (
            _patch_onboarding(head_validators=[validator_key]),
            mock.patch.object(
                BuilderDepositCrud, 'delete_all_builder_deposits', side_effect=RuntimeError
            ),
            pytest.raises(RuntimeError),
        ):
            await resolve_builders_onboarding(_chain_head())

        assert NetworkValidatorCrud().get_next_validator_index([]) == 0
        assert get_builder_deposit_keys() == [validator_key]
        assert _onboarding_checkpoint() is None

        with _patch_onboarding(head_validators=[validator_key]):
            await resolve_builders_onboarding(_chain_head())

        assert NetworkValidatorCrud().get_next_validator_index([]) == 1
        assert not BuilderDepositCrud().has_builder_deposits()
        assert _onboarding_checkpoint() == GLAMSTERDAM_EPOCH


@pytest.mark.usefixtures('glamsterdam_epoch')
class TestResolveParity:
    @pytest.mark.parametrize('old_database', [True, False])
    async def test_old_and_fresh_databases_count_the_same_validators(self, old_database):
        """
        An old database saved all valid deposits as validators and removes the builders,
        a fresh one filters the builder deposits at the scan and adds the processed ones.
        Both must end with the same validators.
        """
        processed = faker.validator_public_key()
        pending_at_fork = faker.validator_public_key()
        builder_then_validator = faker.validator_public_key()
        regular = faker.validator_public_key()
        post_fork = faker.validator_public_key()
        events = [
            create_deposit_event(processed, b'\xb0', block_number=10),
            create_deposit_event(pending_at_fork, b'\xb0', block_number=11),
            create_deposit_event(builder_then_validator, b'\xb0', block_number=12),
            create_deposit_event(regular, b'\x01', block_number=13),
            create_deposit_event(post_fork, b'\xb0', block_number=950),
            create_deposit_event(builder_then_validator, b'\x01', block_number=951),
        ]
        # The consensus layer processed all but the 0xB0 deposit pending at the fork
        head_validators = [processed, builder_then_validator, regular, post_fork]
        all_public_keys = [processed, pending_at_fork, builder_then_validator, regular, post_fork]

        if old_database:
            NetworkValidatorCrud().save_network_validators(
                [
                    NetworkValidator(public_key=get_public_key(e), block_number=e['blockNumber'])
                    for e in events
                ]
            )
            _set_network_validators_checkpoint()
        else:
            await run_network_validators_processor(
                events,
                CHAIN_HEAD_BLOCK,
                slot_by_block=lambda block: (
                    settings.network_config.GLAMSTERDAM_SLOT - 1
                    if block < FORK_BLOCK
                    else settings.network_config.GLAMSTERDAM_SLOT
                ),
            )

        with (
            _patch_onboarding(
                builders=[pending_at_fork, builder_then_validator], head_validators=head_validators
            ),
            patch_deposit_signature(),
            patch_tail_events(events[-2:]),
        ):
            await resolve_builders_onboarding(_chain_head())

        crud = NetworkValidatorCrud()
        assert crud.get_next_validator_index([]) == 4
        assert crud.get_registered_public_keys(all_public_keys) == {
            processed,
            builder_then_validator,
            regular,
            post_fork,
        }


@pytest.mark.usefixtures('glamsterdam_epoch')
class TestIsValidatorApprovalsBlocked:
    def test_not_blocked_before_fork(self):
        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1):
            assert not is_validator_approvals_blocked()

    def test_blocked_by_saved_builder_deposit(self):
        save_builder_deposit(BlockNumber(10))

        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1):
            assert is_validator_approvals_blocked()

    def test_blocked_after_fork_until_resolved(self):
        with _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT):
            assert is_validator_approvals_blocked()

            _set_onboarding_checkpoint()
            assert not is_validator_approvals_blocked()


@pytest.mark.usefixtures('glamsterdam_epoch')
class TestGetValidatorsStartIndex:
    async def test_counts_tail_validators(self):
        save_network_validator(BlockNumber(5))
        event = create_deposit_event(withdrawal_credentials_prefix=b'\x01')

        with (
            _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1),
            patch_deposit_signature(),
            patch_tail_events([event]),
        ):
            assert await get_validators_start_index() == 2

    async def test_raises_for_unsaved_builder_deposit(self):
        event = create_deposit_event(withdrawal_credentials_prefix=b'\xb0')

        with (
            _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1),
            patch_deposit_signature(),
            patch_block_slot(lambda _: settings.network_config.GLAMSTERDAM_SLOT - 1),
            patch_tail_events([event]),
            pytest.raises(ValidatorIndexUnknownError),
        ):
            await get_validators_start_index()

    async def test_raises_while_blocked(self):
        with (
            _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT),
            patch_tail_events([]) as events_mock,
            pytest.raises(ValidatorIndexUnknownError),
        ):
            await get_validators_start_index()

        events_mock.assert_not_awaited()

    async def test_raises_for_saved_builder_deposit_with_empty_tail(self):
        save_builder_deposit(BlockNumber(10))

        with (
            _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1),
            patch_tail_events([]),
            pytest.raises(ValidatorIndexUnknownError),
        ):
            await get_validators_start_index()

    async def test_post_fork_builder_credentials_do_not_block(self):
        _set_onboarding_checkpoint()
        event = create_deposit_event(withdrawal_credentials_prefix=b'\xb0')

        with (
            _patch_current_slot(_chain_head_slot()),
            patch_deposit_signature(),
            patch_block_slot(lambda _: settings.network_config.GLAMSTERDAM_SLOT + 1),
            patch_tail_events([event]),
        ):
            assert await get_validators_start_index() == 1


class TestGlamsterdamNotScheduled:
    @pytest.fixture(autouse=True)
    def glamsterdam_not_scheduled(self, fake_settings, no_fork_builders) -> Iterator[None]:
        with mock.patch.object(settings.network_config, 'GLAMSTERDAM_EPOCH', FAR_FUTURE_EPOCH):
            yield

    def test_not_blocked_without_builder_deposits(self):
        assert not is_validator_approvals_blocked()

    async def test_start_index_is_the_validators_count(self):
        save_network_validator(BlockNumber(1))
        save_network_validator(BlockNumber(2))

        with patch_tail_events([]):
            assert await get_validators_start_index() == 2


@pytest.mark.usefixtures('glamsterdam_epoch')
class TestRegistrationGuard:
    async def test_register_new_validators_skipped_while_blocked(self, caplog):
        with (
            mock.patch('src.validators.tasks.is_validator_approvals_blocked', return_value=True),
            mock.patch('src.validators.tasks.get_protocol_config') as protocol_config_mock,
            caplog.at_level(logging.WARNING),
        ):
            result = await register_new_validators(
                vault_assets=Gwei(100 * 10**9), harvest_params=None, keystore=None, relayer=None
            )

        assert result is None
        protocol_config_mock.assert_not_called()
        assert len(caplog.records) == 1

    async def test_blocked_operator_without_balance_logs_nothing(self, caplog):
        with (
            mock.patch('src.validators.tasks.is_validator_approvals_blocked', return_value=True),
            caplog.at_level(logging.WARNING),
        ):
            result = await register_new_validators(
                vault_assets=Gwei(0), harvest_params=None, keystore=None, relayer=None
            )

        assert result is None
        assert not caplog.records

    async def test_unknown_index_skips_the_cycle(self, caplog):
        with (
            mock.patch(
                'src.validators.tasks._register_new_validators',
                side_effect=ValidatorIndexUnknownError,
            ),
            caplog.at_level(logging.WARNING),
        ):
            result = await register_new_validators(
                vault_assets=Gwei(100 * 10**9), harvest_params=None, keystore=None, relayer=None
            )

        assert result is None
        assert len(caplog.records) == 1

    async def test_unknown_index_in_approval_polling_sends_no_transaction(self, caplog):
        with (
            _patch_current_slot(settings.network_config.GLAMSTERDAM_SLOT - 1),
            mock.patch('src.validators.tasks.get_protocol_config') as tasks_protocol_config_mock,
            mock.patch(
                'src.validators.oracles.get_protocol_config'
            ) as oracles_protocol_config_mock,
            mock.patch(
                'src.validators.tasks.validators_registry_contract.get_registry_root',
                return_value='0x01',
            ),
            mock.patch(
                'src.validators.tasks.get_validators_for_registration',
                return_value=[MagicMock()],
            ),
            mock.patch('src.validators.tasks.get_validators_manager_signature', return_value='0x'),
            mock.patch('src.validators.tasks.check_gas_price', return_value=True),
            mock.patch(
                'src.validators.oracles.create_approval_request',
                side_effect=ValidatorIndexUnknownError,
            ),
            mock.patch(
                'src.validators.tasks.tx_register_validators', new_callable=AsyncMock
            ) as register_mock,
            caplog.at_level(logging.WARNING),
        ):
            tasks_protocol_config_mock.return_value.validators_approval_batch_limit = 10
            oracles_protocol_config_mock.return_value.signature_validity_period = 60

            result = await register_new_validators(
                vault_assets=Gwei(100 * 10**9), harvest_params=None, keystore=None, relayer=None
            )

        assert result is None
        register_mock.assert_not_called()
        assert len(caplog.records) == 1


@contextmanager
def _patch_current_slot(slot: int) -> Iterator[None]:
    with mock.patch(
        'src.validators.builders_onboarding.calc_slot_by_block_timestamp', return_value=slot
    ):
        yield


def _save_builder_deposits(*public_keys: HexStr) -> None:
    for index, public_key in enumerate(public_keys):
        save_builder_deposit(BlockNumber(10 + index), public_key)


def _set_network_validators_checkpoint(block_number: BlockNumber = CHAIN_HEAD_BLOCK) -> None:
    CheckpointCrud().update_network_validators_checkpoint(block_number)


def _onboarding_checkpoint() -> int | None:
    return CheckpointCrud().get_checkpoint(CheckpointCrud.CHECKPOINT_BUILDERS_ONBOARDING)


def _set_onboarding_checkpoint() -> None:
    CheckpointCrud().update_checkpoint(
        CheckpointCrud.CHECKPOINT_BUILDERS_ONBOARDING, GLAMSTERDAM_EPOCH
    )


def _chain_head_slot() -> int:
    return settings.network_config.GLAMSTERDAM_SLOT + 10


def _chain_head(slot: int | None = None) -> ChainHead:
    return create_chain_head(slot=slot or _chain_head_slot(), block_number=CHAIN_HEAD_BLOCK)


def _pending_deposit(public_key: HexStr, signature: str) -> dict:
    return {
        'pubkey': public_key,
        'withdrawal_credentials': '0x01' + '00' * 31,
        'amount': '32000000000',
        'signature': signature,
        'slot': '1',
    }


@contextmanager
def _patch_onboarding(
    builders: list[HexStr] | None = None,
    pending_deposits: list[dict] | None = None,
    head_validators: list[HexStr] | None = None,
) -> Iterator[_Mocks]:
    """
    Consensus node answers for the fork state and the chain head validators.
    The last pre-fork payload is the block before the fork block.
    """
    consensus_mock = MagicMock()
    consensus_mock.get_builders = AsyncMock(
        return_value=[
            {'index': str(i), 'status': 'active', 'builder': {'pubkey': key}}
            for i, key in enumerate(builders or [])
        ]
    )
    consensus_mock.get_pending_deposits = AsyncMock(return_value=pending_deposits or [])
    fork_head_mock = AsyncMock(
        return_value=create_chain_head(
            epoch=GLAMSTERDAM_EPOCH,
            slot=settings.network_config.GLAMSTERDAM_SLOT,
            block_number=FORK_BLOCK - 1,
        )
    )

    with (
        mock.patch('src.validators.builders_onboarding.consensus_client', consensus_mock),
        mock.patch('src.validators.builders_onboarding.get_chain_epoch_head', fork_head_mock),
        mock.patch(
            'src.validators.builders_onboarding.fetch_consensus_validators',
            return_value=[create_consensus_validator(public_key=k) for k in head_validators or []],
        ) as validators_mock,
    ):
        yield _Mocks(consensus_mock, validators_mock, fork_head_mock)
