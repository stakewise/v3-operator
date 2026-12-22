from unittest import mock

import pytest
from eth_typing import BlockNumber
from sw_utils import FAR_FUTURE_EPOCH
from sw_utils.tests import faker
from web3 import Web3

from src.config.settings import settings
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
)
from src.validators.event_processors import (
    NetworkValidatorsProcessor,
    _get_network_validators_from_block,
    get_latest_deposits,
)
from src.validators.typings import BuilderDeposit, NetworkValidator

MODULE = 'src.validators.event_processors'
BUILDER_CREDS = b'\xb0' + b'\x00' * 31
COMPOUNDING_CREDS = b'\x02' + b'\x00' * 31

pytestmark = pytest.mark.usefixtures('validators_db', 'glamsterdam_epoch')


@pytest.fixture(autouse=True)
def _mock_registry_contract():
    with mock.patch(f'{MODULE}.ValidatorsRegistryContract'):
        yield


class TestNetworkValidatorsProcessor:
    async def test_splits_builder_deposits(self):
        pre_fork_builder = _deposit_event(10, BUILDER_CREDS)
        pre_fork_validator = _deposit_event(11, COMPOUNDING_CREDS)
        post_fork_builder_creds = _deposit_event(20, BUILDER_CREDS)
        events = [pre_fork_builder, pre_fork_validator, post_fork_builder_creds]

        with _patch_parse_event(), _patch_block_slot(fork_block=20):
            await NetworkValidatorsProcessor().process_events(events, BlockNumber(30))

        pre_fork_builder_key = Web3.to_hex(pre_fork_builder['args']['pubkey'])
        assert BuilderDepositCrud().get_builder_deposits() == [
            BuilderDeposit(pre_fork_builder_key, BlockNumber(10))
        ]
        public_keys = [Web3.to_hex(e['args']['pubkey']) for e in events]
        assert NetworkValidatorCrud().get_registered_public_keys(public_keys) == set(
            public_keys[1:]
        )
        assert CheckpointCrud().get_network_validators_checkpoint() == 30

    async def test_builder_deposit_to_registered_validator(self):
        """A 0xB0 deposit tops up an existing validator, the validator index is not affected."""
        event = _deposit_event(10, BUILDER_CREDS)
        public_key = Web3.to_hex(event['args']['pubkey'])
        NetworkValidatorCrud().save_network_validators(
            [NetworkValidator(public_key, BlockNumber(5))]
        )

        with _patch_parse_event(), _patch_block_slot(fork_block=20):
            await NetworkValidatorsProcessor().process_events([event], BlockNumber(30))

        assert not BuilderDepositCrud().has_builder_deposits()

    async def test_glamsterdam_not_scheduled(self):
        event = _deposit_event(10, BUILDER_CREDS)

        with (
            mock.patch.object(settings.network_config, 'GLAMSTERDAM_EPOCH', FAR_FUTURE_EPOCH),
            _patch_parse_event(),
            mock.patch(f'{MODULE}.calc_slot_by_block_number') as calc_slot,
        ):
            await NetworkValidatorsProcessor().process_events([event], BlockNumber(30))

        calc_slot.assert_not_called()
        assert BuilderDepositCrud().has_builder_deposits()


class TestGetNetworkValidatorsFromBlock:
    def test_genesis(self):
        assert (
            _get_network_validators_from_block()
            == settings.network_config.VALIDATORS_REGISTRY_GENESIS_BLOCK
        )

    def test_last_validator_fallback(self):
        NetworkValidatorCrud().save_network_validators(
            [NetworkValidator(faker.validator_public_key(), BlockNumber(50))]
        )
        assert _get_network_validators_from_block() == 51

    def test_checkpoint(self):
        NetworkValidatorCrud().save_network_validators(
            [NetworkValidator(faker.validator_public_key(), BlockNumber(50))]
        )
        CheckpointCrud().update_network_validators_checkpoint(BlockNumber(80))
        assert _get_network_validators_from_block() == 81


async def test_get_latest_deposits():
    CheckpointCrud().update_network_validators_checkpoint(BlockNumber(80))
    builder = _deposit_event(90, BUILDER_CREDS)
    validator = _deposit_event(91, COMPOUNDING_CREDS)

    with (
        _patch_parse_event(),
        _patch_block_slot(fork_block=100),
        mock.patch(f'{MODULE}.validators_registry_contract') as registry,
    ):
        registry.get_deposit_events = mock.AsyncMock(return_value=[builder, validator])
        public_keys, builder_deposits = await get_latest_deposits()

    registry.get_deposit_events.assert_awaited_once_with(from_block=81)
    assert public_keys == {Web3.to_hex(validator['args']['pubkey'])}
    assert builder_deposits == [
        BuilderDeposit(Web3.to_hex(builder['args']['pubkey']), BlockNumber(90))
    ]


def _deposit_event(block_number: int, withdrawal_credentials: bytes) -> dict:
    return {
        'blockNumber': block_number,
        'args': {
            'pubkey': Web3.to_bytes(hexstr=faker.validator_public_key()),
            'withdrawal_credentials': withdrawal_credentials,
        },
    }


def _parse_event(event: dict, _fork_version: bytes) -> NetworkValidator:
    return NetworkValidator(
        public_key=Web3.to_hex(event['args']['pubkey']),
        block_number=BlockNumber(event['blockNumber']),
    )


def _patch_parse_event():
    return mock.patch(f'{MODULE}.process_network_validator_event', side_effect=_parse_event)


def _patch_block_slot(fork_block: int):
    """Blocks from `fork_block` on are processed by Glamsterdam rules."""

    async def calc_slot(block_number: BlockNumber) -> int:
        return (
            settings.network_config.GLAMSTERDAM_SLOT
            if block_number >= fork_block
            else settings.network_config.GLAMSTERDAM_SLOT - 1
        )

    return mock.patch(f'{MODULE}.calc_slot_by_block_number', side_effect=calc_slot)
