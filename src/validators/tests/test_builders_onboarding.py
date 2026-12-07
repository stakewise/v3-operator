import asyncio
import logging
from contextlib import contextmanager
from typing import Iterator, NamedTuple
from unittest import mock
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import ClientResponseError
from eth_typing import BlockNumber, HexStr
from sw_utils import ChainHead
from sw_utils.tests import faker
from web3.types import Gwei

from src.common.tests.factories import create_chain_head
from src.validators.builders_onboarding import (
    _state,
    get_validators_start_index,
    is_validator_approvals_blocked,
    mark_network_validators_filtered_if_empty,
    resolve_builders_onboarding,
)
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
)
from src.validators.event_processors import NetworkValidatorsProcessor
from src.validators.exceptions import ValidatorIndexUnknownError
from src.validators.tasks import register_new_validators
from src.validators.tests.factories import (
    FORK_EPOCH,
    FORK_SLOT,
    create_consensus_validator,
    create_deposit_event,
    get_public_key,
    patch_block_slot,
    patch_deposit_signature,
    patch_tail_events,
    save_builder_deposit,
    save_network_validator,
)
from src.validators.typings import BuilderDeposit, NetworkValidator

CHAIN_HEAD_BLOCK = BlockNumber(1000)
FORK_BLOCK = BlockNumber(900)

pytestmark = pytest.mark.usefixtures('validators_db')


class _Mocks(NamedTuple):
    consensus: MagicMock
    validators: AsyncMock


@pytest.fixture(autouse=True)
def _reset_network_validators_filtered(monkeypatch) -> None:
    monkeypatch.setattr(_state, 'network_validators_filtered', False)


@pytest.fixture
def network_validators_scanned(validators_db) -> None:
    _set_network_validators_checkpoint(CHAIN_HEAD_BLOCK)


@pytest.mark.usefixtures('fork_epoch')
class TestWaitsForNetworkValidators:
    @pytest.mark.parametrize('scanned_block', [None, CHAIN_HEAD_BLOCK - 1])
    async def test_waits_for_network_validators(self, scanned_block):
        if scanned_block is not None:
            _set_network_validators_checkpoint(BlockNumber(scanned_block))

        with _patch_onboarding() as mocks:
            await resolve_builders_onboarding(_chain_head())

        mocks.consensus.get_builders.assert_not_called()
        assert _onboarding_checkpoint() is None


@pytest.mark.usefixtures('fork_epoch', 'network_validators_scanned')
class TestResolveBuildersOnboarding:
    async def test_not_run_before_fork(self):
        _save_builder_deposits(faker.validator_public_key())

        with _patch_onboarding() as mocks:
            await resolve_builders_onboarding(_chain_head(slot=FORK_SLOT - 1))

        mocks.consensus.get_builders.assert_not_called()
        assert len(_builder_deposit_keys()) == 1
        assert _onboarding_checkpoint() is None

    async def test_runs_once(self):
        with _patch_onboarding() as mocks:
            await resolve_builders_onboarding(_chain_head())
            await resolve_builders_onboarding(_chain_head(slot=FORK_SLOT + 1))

        mocks.consensus.get_builders.assert_awaited_once_with(state_id=str(FORK_SLOT))
        assert _onboarding_checkpoint() == FORK_EPOCH

    async def test_builder_deposits_resolved(self):
        validator_key = faker.validator_public_key()
        builder_key = faker.validator_public_key()
        _save_builder_deposits(validator_key, builder_key)

        with _patch_onboarding(head_validators=[validator_key]) as mocks:
            await resolve_builders_onboarding(_chain_head())

        # validators are looked up at the chain head
        mocks.validators.assert_awaited_once_with(
            [validator_key, builder_key], slot=str(FORK_SLOT + 10)
        )
        assert NetworkValidatorCrud().get_registered_public_keys([validator_key, builder_key]) == {
            validator_key
        }
        assert _builder_deposit_keys() == []
        assert _onboarding_checkpoint() == FORK_EPOCH

    # pylint: disable-next=too-many-locals
    async def test_removal_rule(self):
        builder_only = faker.validator_public_key()
        invalid_pending = faker.validator_public_key()
        builder_and_validator = faker.validator_public_key()
        valid_pending = faker.validator_public_key()
        post_fork_deposit = faker.validator_public_key()
        post_fork_builder = faker.validator_public_key()
        regular_validator = faker.validator_public_key()

        saved_keys = [
            builder_only,
            invalid_pending,
            builder_and_validator,
            valid_pending,
            post_fork_deposit,
            regular_validator,
        ]
        for key in saved_keys:
            save_network_validator(BlockNumber(10), key)

        pending_deposits = [
            _pending_deposit(invalid_pending, signature='0x' + '11' * 96),
            _pending_deposit(valid_pending, signature='0x' + '22' * 96),
        ]
        deposit_events = [create_deposit_event(public_key=post_fork_deposit, block_number=950)]

        with (
            _patch_onboarding(
                builders=[
                    builder_only,
                    invalid_pending,
                    builder_and_validator,
                    valid_pending,
                    post_fork_deposit,
                    post_fork_builder,
                ],
                pending_deposits=pending_deposits,
                head_validators=[builder_and_validator, regular_validator],
            ) as mocks,
            mock.patch(
                'src.validators.builders_onboarding.is_valid_deposit_data_signature',
                side_effect=lambda *args: args[2] == bytes.fromhex('22' * 96),
            ),
            patch_deposit_signature(),
            patch_tail_events(deposit_events) as events_mock,
        ):
            await resolve_builders_onboarding(_chain_head())

        # validators are looked up at the chain head
        assert mocks.validators.await_args.kwargs['slot'] == str(FORK_SLOT + 10)
        events_mock.assert_awaited_once_with(from_block=FORK_BLOCK, to_block=CHAIN_HEAD_BLOCK)

        registered = NetworkValidatorCrud().get_registered_public_keys(
            [*saved_keys, post_fork_builder]
        )
        assert registered == {
            builder_and_validator,
            valid_pending,
            post_fork_deposit,
            regular_validator,
        }
        assert _onboarding_checkpoint() == FORK_EPOCH

    async def test_deposit_events_from_fork_block(self):
        builder_only = save_network_validator(BlockNumber(10))

        with (
            _patch_onboarding(builders=[builder_only]) as mocks,
            patch_tail_events([]) as events_mock,
        ):
            await resolve_builders_onboarding(_chain_head())

        assert mocks.consensus.fork_head.await_args.args == (FORK_EPOCH,)
        events_mock.assert_awaited_once_with(from_block=FORK_BLOCK, to_block=CHAIN_HEAD_BLOCK)
        assert NetworkValidatorCrud().get_next_validator_index([]) == 0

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
        assert _builder_deposit_keys() == [validator_key]
        assert _onboarding_checkpoint() is None

        with _patch_onboarding(head_validators=[validator_key]):
            await resolve_builders_onboarding(_chain_head())

        assert NetworkValidatorCrud().get_next_validator_index([]) == 1
        assert _builder_deposit_keys() == []
        assert _onboarding_checkpoint() == FORK_EPOCH


@pytest.mark.usefixtures('fork_epoch')
class TestResolveParity:
    async def test_old_and_fresh_databases_count_the_same_validators(self):
        """
        An old database saved all valid deposits as validators and removes the builders,
        a fresh one filters the builder deposits at the scan and adds the processed ones.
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
        post_fork_events = events[-2:]
        # The consensus layer processed all but the 0xB0 deposit pending at the fork
        head_validators = [processed, builder_then_validator, regular, post_fork]
        all_public_keys = [processed, pending_at_fork, builder_then_validator, regular, post_fork]

        async def resolve(old_database: bool) -> tuple[int, set[HexStr]]:
            if old_database:
                NetworkValidatorCrud().save_network_validators(
                    [
                        NetworkValidator(
                            public_key=get_public_key(e), block_number=e['blockNumber']
                        )
                        for e in events
                    ]
                )
                _set_network_validators_checkpoint(CHAIN_HEAD_BLOCK)
            else:
                mark_network_validators_filtered_if_empty()
                with mock.patch('src.validators.event_processors.ValidatorsRegistryContract'):
                    processor = NetworkValidatorsProcessor()
                with (
                    patch_deposit_signature(),
                    patch_block_slot(
                        lambda block: FORK_SLOT - 1 if block < FORK_BLOCK else FORK_SLOT
                    ),
                ):
                    await processor.process_events(events, CHAIN_HEAD_BLOCK)

            with (
                _patch_onboarding(
                    builders=[pending_at_fork, builder_then_validator],
                    head_validators=head_validators,
                ),
                patch_deposit_signature(),
                patch_tail_events(post_fork_events),
            ):
                await resolve_builders_onboarding(_chain_head())

            crud = NetworkValidatorCrud()
            return crud.get_next_validator_index([]), crud.get_registered_public_keys(
                all_public_keys
            )

        old_result = await resolve(old_database=True)
        _reset_database()
        fresh_result = await resolve(old_database=False)

        assert old_result == fresh_result
        assert old_result == (4, {processed, builder_then_validator, regular, post_fork})


class TestNetworkValidatorsFilteredFlag:
    def test_set_when_database_is_empty(self):
        mark_network_validators_filtered_if_empty()

        assert _state.network_validators_filtered is True

    def test_not_set_when_validators_exist(self):
        save_network_validator(BlockNumber(1))

        mark_network_validators_filtered_if_empty()

        assert _state.network_validators_filtered is False

    def test_not_dropped_by_later_validators(self):
        mark_network_validators_filtered_if_empty()
        save_network_validator(BlockNumber(1))

        mark_network_validators_filtered_if_empty()

        assert _state.network_validators_filtered is True


@pytest.mark.usefixtures('fork_epoch', 'network_validators_scanned')
class TestForkStateUnavailable:
    @pytest.mark.parametrize('failing_method', ['get_builders', 'get_pending_deposits'])
    async def test_rescans_network_validators_without_flag(self, failing_method):
        stale_validator = save_network_validator(BlockNumber(10))
        stale_builder_deposit = faker.validator_public_key()
        rescanned_deposit = faker.validator_public_key()
        _save_builder_deposits(stale_builder_deposit)

        async def rescan(block_number: BlockNumber, is_startup: bool) -> None:
            # The rescan finds a builder deposit that became a validator
            assert NetworkValidatorCrud().get_last_network_validator() is None
            assert _state.network_validators_filtered is True
            assert (
                CheckpointCrud().get_checkpoint(CheckpointCrud.CHECKPOINT_NETWORK_VALIDATORS)
                is None
            )
            BuilderDepositCrud().save_builder_deposits(
                [BuilderDeposit(public_key=rescanned_deposit, block_number=BlockNumber(20))]
            )
            _set_network_validators_checkpoint(block_number)

        with (
            _patch_onboarding(
                builders=[stale_validator],
                head_validators=[rescanned_deposit],
                failing_method=failing_method,
            ),
            mock.patch(
                'src.validators.builders_onboarding.load_genesis_validators'
            ) as genesis_mock,
            mock.patch(
                'src.validators.builders_onboarding.scan_validators_events', side_effect=rescan
            ) as scan_mock,
        ):
            await resolve_builders_onboarding(_chain_head())

        genesis_mock.assert_awaited_once_with()
        scan_mock.assert_awaited_once_with(CHAIN_HEAD_BLOCK, is_startup=True)
        assert NetworkValidatorCrud().get_registered_public_keys(
            [stale_validator, stale_builder_deposit, rescanned_deposit]
        ) == {rescanned_deposit}
        assert _builder_deposit_keys() == []
        assert _onboarding_checkpoint() == FORK_EPOCH
        assert _state.network_validators_filtered is True

    async def test_interrupted_rescan_leaves_empty_database_for_next_scan(self):
        save_network_validator(BlockNumber(10))

        with (
            _patch_onboarding(failing_method='get_builders'),
            mock.patch(
                'src.validators.builders_onboarding.load_genesis_validators',
                side_effect=asyncio.TimeoutError,
            ),
            mock.patch('src.validators.builders_onboarding.scan_validators_events') as scan_mock,
            pytest.raises(asyncio.TimeoutError),
        ):
            await resolve_builders_onboarding(_chain_head())

        scan_mock.assert_not_called()
        assert NetworkValidatorCrud().get_last_network_validator() is None
        assert CheckpointCrud().get_network_validators_checkpoint() is None
        assert _state.network_validators_filtered is True
        assert _onboarding_checkpoint() is None

        # The scanner has to load the dump and scan again before the resolution continues
        with _patch_onboarding() as mocks:
            await resolve_builders_onboarding(_chain_head())

        mocks.consensus.get_builders.assert_not_called()

    async def test_keeps_validators_with_flag(self):
        mark_network_validators_filtered_if_empty()
        saved = save_network_validator(BlockNumber(10))

        with (
            _patch_onboarding(builders=[saved], failing_method='get_builders'),
            mock.patch('src.validators.builders_onboarding.scan_validators_events') as scan_mock,
        ):
            await resolve_builders_onboarding(_chain_head())

        scan_mock.assert_not_called()
        assert NetworkValidatorCrud().get_registered_public_keys([saved]) == {saved}
        assert _onboarding_checkpoint() == FORK_EPOCH

    async def test_rescans_only_once_per_process(self):
        save_network_validator(BlockNumber(10))

        with (
            _patch_onboarding(failing_method='get_builders'),
            mock.patch('src.validators.builders_onboarding.load_genesis_validators'),
            mock.patch(
                'src.validators.builders_onboarding.scan_validators_events',
                side_effect=lambda block_number, is_startup: _set_network_validators_checkpoint(
                    block_number
                ),
            ) as scan_mock,
        ):
            await resolve_builders_onboarding(_chain_head())
            # The resolution is run again, e.g. after an interrupted attempt
            CheckpointCrud().delete_checkpoint(CheckpointCrud.CHECKPOINT_BUILDERS_ONBOARDING)
            await resolve_builders_onboarding(_chain_head())

        scan_mock.assert_awaited_once()
        assert _state.network_validators_filtered is True
        assert _onboarding_checkpoint() == FORK_EPOCH

    async def test_other_errors_are_not_swallowed(self):
        saved = save_network_validator(BlockNumber(10))

        with (
            _patch_onboarding(failing_method='get_builders', error=asyncio.TimeoutError()),
            mock.patch('src.validators.builders_onboarding.scan_validators_events') as scan_mock,
            pytest.raises(asyncio.TimeoutError),
        ):
            await resolve_builders_onboarding(_chain_head())

        scan_mock.assert_not_called()
        assert NetworkValidatorCrud().get_registered_public_keys([saved]) == {saved}
        assert _state.network_validators_filtered is False
        assert _onboarding_checkpoint() is None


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

        with (
            _patch_current_slot(FORK_SLOT - 1),
            patch_deposit_signature(),
            patch_tail_events([event]),
        ):
            assert await get_validators_start_index() == 2

    async def test_raises_for_unsaved_builder_deposit(self):
        event = create_deposit_event(withdrawal_credentials_prefix=b'\xb0')

        with (
            _patch_current_slot(FORK_SLOT - 1),
            patch_deposit_signature(),
            patch_block_slot(lambda _: FORK_SLOT - 1),
            patch_tail_events([event]),
            pytest.raises(ValidatorIndexUnknownError),
        ):
            await get_validators_start_index()

    async def test_raises_while_blocked(self):
        with (
            _patch_current_slot(FORK_SLOT),
            patch_tail_events([]) as events_mock,
            pytest.raises(ValidatorIndexUnknownError),
        ):
            await get_validators_start_index()

        events_mock.assert_not_awaited()

    async def test_raises_for_saved_builder_deposit_with_empty_tail(self):
        save_builder_deposit(BlockNumber(10))

        with (
            _patch_current_slot(FORK_SLOT - 1),
            patch_tail_events([]),
            pytest.raises(ValidatorIndexUnknownError),
        ):
            await get_validators_start_index()

    async def test_post_fork_builder_credentials_do_not_block(self):
        CheckpointCrud().update_checkpoint(
            CheckpointCrud.CHECKPOINT_BUILDERS_ONBOARDING, FORK_EPOCH
        )
        event = create_deposit_event(withdrawal_credentials_prefix=b'\xb0')

        with (
            _patch_current_slot(FORK_SLOT + 10),
            patch_deposit_signature(),
            patch_block_slot(lambda _: FORK_SLOT + 1),
            patch_tail_events([event]),
        ):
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
            _patch_current_slot(FORK_SLOT - 1),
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


def _builder_deposit_keys() -> list[HexStr]:
    return [d.public_key for d in BuilderDepositCrud().get_builder_deposits()]


def _set_network_validators_checkpoint(block_number: BlockNumber) -> None:
    CheckpointCrud().update_network_validators_checkpoint(block_number)


def _onboarding_checkpoint() -> int | None:
    return CheckpointCrud().get_checkpoint(CheckpointCrud.CHECKPOINT_BUILDERS_ONBOARDING)


def _reset_database() -> None:
    NetworkValidatorCrud().delete_all_network_validators()
    BuilderDepositCrud().delete_all_builder_deposits()
    checkpoint_crud = CheckpointCrud()
    for name in (
        checkpoint_crud.CHECKPOINT_NETWORK_VALIDATORS,
        checkpoint_crud.CHECKPOINT_BUILDERS_ONBOARDING,
    ):
        checkpoint_crud.delete_checkpoint(name)


def _chain_head(slot: int = FORK_SLOT + 10) -> ChainHead:
    return create_chain_head(slot=slot, block_number=CHAIN_HEAD_BLOCK)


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
    failing_method: str | None = None,
    error: Exception | None = None,
) -> Iterator[_Mocks]:
    """
    Consensus node answers for the fork state and the chain head validators.
    The last pre-fork payload is the block before the fork block.
    `failing_method` of the consensus client raises `error`, a 404 by default.
    """
    consensus_mock = MagicMock()
    consensus_mock.get_builders = AsyncMock(
        return_value=[
            {'index': str(i), 'status': 'active', 'builder': {'pubkey': key}}
            for i, key in enumerate(builders or [])
        ]
    )
    consensus_mock.get_pending_deposits = AsyncMock(return_value=pending_deposits or [])
    consensus_mock.fork_head = AsyncMock(
        return_value=create_chain_head(
            epoch=FORK_EPOCH, slot=FORK_SLOT, block_number=FORK_BLOCK - 1
        )
    )
    if failing_method:
        getattr(consensus_mock, failing_method).side_effect = error or _response_error(404)

    with (
        mock.patch('src.validators.builders_onboarding.consensus_client', consensus_mock),
        mock.patch(
            'src.validators.builders_onboarding.get_chain_epoch_head', consensus_mock.fork_head
        ),
        mock.patch(
            'src.validators.builders_onboarding.fetch_consensus_validators',
            return_value=[create_consensus_validator(public_key=k) for k in head_validators or []],
        ) as validators_mock,
    ):
        yield _Mocks(consensus_mock, validators_mock)


def _response_error(status: int) -> ClientResponseError:
    return ClientResponseError(request_info=MagicMock(), history=(), status=status)
