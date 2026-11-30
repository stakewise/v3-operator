from unittest import mock

import pytest
from eth_typing import BlockNumber
from sw_utils.tests import faker

from src.config.networks import HOODI, NETWORKS
from src.config.settings import settings
from src.validators.database import CheckpointCrud, NetworkValidatorCrud
from src.validators.event_processors import (
    NetworkValidatorsProcessor,
    NetworkValidatorsStartupProcessor,
    VaultV2ValidatorsProcessor,
    VaultValidatorsProcessor,
    get_latest_network_validator_public_keys,
    get_latest_vault_v2_validator_public_keys,
    get_validators_start_index,
)
from src.validators.typings import NetworkValidator


@pytest.fixture
def network_validators_processor(fake_settings) -> NetworkValidatorsProcessor:
    with mock.patch('src.validators.event_processors.ValidatorsRegistryContract'):
        return NetworkValidatorsProcessor()


@pytest.fixture
def vault_validators_processor(fake_settings) -> VaultValidatorsProcessor:
    with mock.patch('src.validators.event_processors.VaultContract'):
        return VaultValidatorsProcessor(settings.vault)


@pytest.fixture
def vault_v2_validators_processor(fake_settings) -> VaultV2ValidatorsProcessor:
    with mock.patch('src.validators.event_processors.VaultContract'):
        return VaultV2ValidatorsProcessor(settings.vault)


class TestNetworkValidatorsProcessorFromBlock:
    async def test_no_checkpoint_no_validators(
        self, network_validator_crud, checkpoint_crud, network_validators_processor
    ):
        assert (
            await network_validators_processor.get_from_block()
            == NETWORKS[HOODI].VALIDATORS_REGISTRY_GENESIS_BLOCK
        )

    @pytest.mark.parametrize(
        ('checkpoint', 'expected'),
        [(900, 901), (0, 1)],
    )
    async def test_checkpoint_wins_over_last_validator(
        self,
        network_validator_crud,
        checkpoint_crud,
        network_validators_processor,
        checkpoint,
        expected,
    ):
        _save_network_validator(network_validator_crud, BlockNumber(500))
        checkpoint_crud.update_network_validators_checkpoint(BlockNumber(checkpoint))

        assert await network_validators_processor.get_from_block() == BlockNumber(expected)

    @pytest.mark.parametrize('offset', [-10, 10])
    async def test_fallback_to_last_validator(
        self, network_validator_crud, checkpoint_crud, network_validators_processor, offset
    ):
        # The genesis validators dump may be newer than a database last synced below it
        last_block = NETWORKS[HOODI].CHECKPOINTS.GENESIS_VALIDATORS_LAST_BLOCK + offset
        _save_network_validator(network_validator_crud, BlockNumber(last_block))

        assert await network_validators_processor.get_from_block() == BlockNumber(last_block + 1)


class TestNetworkValidatorsProcessorProcessEvents:
    @pytest.mark.parametrize(
        ('processor_class', 'parser'),
        [
            (NetworkValidatorsProcessor, 'process_network_validator_events'),
            (NetworkValidatorsStartupProcessor, 'process_network_validator_events_multiprocessing'),
        ],
    )
    async def test_saves_validators_and_checkpoint(
        self, network_validator_crud, checkpoint_crud, processor_class, parser
    ):
        with mock.patch('src.validators.event_processors.ValidatorsRegistryContract'):
            processor = processor_class()
        validator = NetworkValidator(
            public_key=faker.validator_public_key(), block_number=BlockNumber(100)
        )
        to_block = BlockNumber(100_000)

        with mock.patch(f'src.validators.event_processors.{parser}', return_value=[validator]):
            await processor.process_events([mock.Mock()], to_block)

        assert network_validator_crud.is_validator_registered(validator.public_key)
        assert await processor.get_from_block() == to_block + 1

    async def test_checkpoint_advances_without_validators(
        self, network_validator_crud, checkpoint_crud, network_validators_processor
    ):
        to_block = BlockNumber(NETWORKS[HOODI].VALIDATORS_REGISTRY_GENESIS_BLOCK + 100)

        await network_validators_processor.process_events([], to_block)

        assert await network_validators_processor.get_from_block() == to_block + 1
        assert network_validator_crud.get_last_network_validator() is None

    async def test_saves_in_one_transaction(
        self, network_validator_crud, checkpoint_crud, network_validators_processor
    ):
        validator = NetworkValidator(
            public_key=faker.validator_public_key(), block_number=BlockNumber(100)
        )

        with (
            mock.patch(
                'src.validators.event_processors.process_network_validator_events',
                return_value=[validator],
            ),
            mock.patch.object(
                CheckpointCrud, 'update_network_validators_checkpoint', side_effect=RuntimeError
            ),
            pytest.raises(RuntimeError),
        ):
            await network_validators_processor.process_events([mock.Mock()], BlockNumber(100_000))

        assert network_validator_crud.get_last_network_validator() is None


class TestGetLatestNetworkValidatorPublicKeys:
    async def test_starts_after_checkpoint(self, network_validator_crud, checkpoint_crud):
        _save_network_validator(network_validator_crud, BlockNumber(500))
        checkpoint_crud.update_network_validators_checkpoint(BlockNumber(900))

        with mock.patch(
            'src.validators.event_processors.validators_registry_contract.get_deposit_events',
            return_value=[],
        ) as events_mock:
            assert await get_latest_network_validator_public_keys() == set()

        events_mock.assert_awaited_once_with(from_block=BlockNumber(901))


class TestGetValidatorsStartIndex:
    async def test_counts_overlapping_validator_once(self, network_validator_crud, checkpoint_crud):
        stored_keys = [faker.validator_public_key() for _ in range(3)]
        network_validator_crud.save_network_validators(
            [NetworkValidator(public_key=key, block_number=BlockNumber(500)) for key in stored_keys]
        )
        checkpoint_crud.update_network_validators_checkpoint(BlockNumber(900))
        # One latest key is already stored, the other one is new
        latest_keys = [stored_keys[0], faker.validator_public_key()]
        events = [{'public_key': key} for key in latest_keys]

        with (
            mock.patch(
                'src.validators.event_processors.validators_registry_contract.get_deposit_events',
                return_value=events,
            ) as events_mock,
            mock.patch(
                'src.validators.event_processors.process_network_validator_event',
                side_effect=lambda event, _: NetworkValidator(
                    public_key=event['public_key'], block_number=BlockNumber(901)
                ),
            ),
        ):
            index = await get_validators_start_index()

        events_mock.assert_awaited_once_with(from_block=BlockNumber(901))
        assert index == 4


class TestVaultValidatorsProcessorFromBlock:
    async def test_uses_checkpoint(self, checkpoint_crud, vault_validators_processor):
        checkpoint_crud.update_validators_checkpoint(BlockNumber(3_500_000))

        assert await vault_validators_processor.get_from_block() == BlockNumber(3_500_001)

    async def test_zero_checkpoint_is_not_a_fallback(
        self, checkpoint_crud, vault_validators_processor
    ):
        checkpoint_crud.update_validators_checkpoint(BlockNumber(0))

        assert await vault_validators_processor.get_from_block() == BlockNumber(1)

    async def test_falls_back_to_keeper_genesis(self, checkpoint_crud, vault_validators_processor):
        keeper_genesis = NETWORKS[HOODI].KEEPER_GENESIS_BLOCK

        assert await vault_validators_processor.get_from_block() == keeper_genesis


class TestVaultV2ValidatorsProcessorFromBlock:
    async def test_uses_checkpoint(self, checkpoint_crud, vault_v2_validators_processor):
        checkpoint_crud.update_validators_checkpoint(BlockNumber(3_500_000))

        assert await vault_v2_validators_processor.get_from_block() == BlockNumber(3_500_001)

    async def test_falls_back_to_keeper_genesis(
        self, checkpoint_crud, vault_v2_validators_processor, monkeypatch
    ):
        keeper_genesis = NETWORKS[HOODI].KEEPER_GENESIS_BLOCK
        monkeypatch.setattr(NETWORKS[HOODI], 'PECTRA_BLOCK', BlockNumber(0))

        assert await vault_v2_validators_processor.get_from_block() == keeper_genesis

    async def test_falls_back_to_pectra_block(
        self, checkpoint_crud, vault_v2_validators_processor, monkeypatch
    ):
        pectra_block = BlockNumber(NETWORKS[HOODI].KEEPER_GENESIS_BLOCK + 1_000)
        monkeypatch.setattr(NETWORKS[HOODI], 'PECTRA_BLOCK', pectra_block)

        assert await vault_v2_validators_processor.get_from_block() == pectra_block


class TestGetLatestVaultV2ValidatorPublicKeys:
    async def test_uses_checkpoint(self, checkpoint_crud):
        checkpoint_crud.update_validators_checkpoint(BlockNumber(3_500_000))

        with mock.patch('src.validators.event_processors.VaultContract') as vault_contract:
            contract = vault_contract.return_value
            contract.get_v2_validator_registered_public_keys = mock.AsyncMock(return_value=[])
            await get_latest_vault_v2_validator_public_keys(settings.vault)

        contract.get_v2_validator_registered_public_keys.assert_awaited_once_with(
            from_block=BlockNumber(3_500_001)
        )

    async def test_falls_back_to_v2_genesis_block(self, checkpoint_crud, monkeypatch):
        pectra_block = BlockNumber(NETWORKS[HOODI].KEEPER_GENESIS_BLOCK + 1_000)
        monkeypatch.setattr(NETWORKS[HOODI], 'PECTRA_BLOCK', pectra_block)

        with mock.patch('src.validators.event_processors.VaultContract') as vault_contract:
            contract = vault_contract.return_value
            contract.get_v2_validator_registered_public_keys = mock.AsyncMock(return_value=[])
            await get_latest_vault_v2_validator_public_keys(settings.vault)

        contract.get_v2_validator_registered_public_keys.assert_awaited_once_with(
            from_block=pectra_block
        )


def _save_network_validator(crud: NetworkValidatorCrud, block_number: BlockNumber) -> None:
    crud.save_network_validators(
        [NetworkValidator(public_key=faker.validator_public_key(), block_number=block_number)]
    )
