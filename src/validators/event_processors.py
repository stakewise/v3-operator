import logging
import struct
from multiprocessing import Pool
from typing import Set

from eth_typing import BlockNumber, ChecksumAddress, HexStr
from sw_utils import EventProcessor, EventScanner, is_valid_deposit_data_signature
from web3 import Web3
from web3.types import EventData

from src.common.clients import execution_non_retry_client
from src.common.contracts import (
    ValidatorsRegistryContract,
    VaultContract,
    validators_registry_contract,
)
from src.config.settings import settings
from src.validators.database import (
    CheckpointCrud,
    NetworkValidatorCrud,
    VaultValidatorCrud,
    transaction,
)
from src.validators.typings import NetworkValidator, VaultValidator

logger = logging.getLogger(__name__)


class NetworkValidatorsProcessor(EventProcessor):
    contract_event = 'DepositEvent'

    def __init__(self) -> None:
        self.contract = ValidatorsRegistryContract(
            execution_client=execution_non_retry_client
        ).contract

    async def get_from_block(self) -> BlockNumber:
        return _get_network_validators_from_block()

    async def process_events(self, events: list[EventData], to_block: BlockNumber) -> None:
        validators = process_network_validator_events(events)
        _save_network_validators(validators, to_block)


class NetworkValidatorsStartupProcessor(NetworkValidatorsProcessor):
    """Use multiprocessing event processor"""

    async def process_events(self, events: list[EventData], to_block: BlockNumber) -> None:
        validators = process_network_validator_events_multiprocessing(events)
        _save_network_validators(validators, to_block)


def process_network_validator_events_multiprocessing(
    events: list[EventData],
) -> list[NetworkValidator]:
    """
    Processes `ValidatorsRegistry` registration events
    and returns the list of valid validators.
    Use multiprocessing to speed up operator startup.
    """
    with Pool(processes=settings.concurrency) as pool:
        results = [
            pool.apply_async(
                process_network_validator_event,
                [event, settings.network_config.GENESIS_FORK_VERSION],
            )
            for event in events
        ]
        for result in results:
            result.wait()
        validators = [result.get() for result in results]
        return [val for val in validators if val]


def process_network_validator_events(events: list[EventData]) -> list[NetworkValidator]:
    """
    Processes `ValidatorsRegistry` registration events
    and returns the list of valid validators.
    Multiprocessing version works slowly on small blocks ranges.
    """
    result: list[NetworkValidator] = []
    for event in events:
        validator = process_network_validator_event(
            event, settings.network_config.GENESIS_FORK_VERSION
        )
        if not validator:
            continue

        result.append(validator)

    return result


class VaultValidatorsProcessor(EventProcessor):
    contract_event = 'ValidatorRegistered'
    vault_address: ChecksumAddress

    def __init__(self, vault_address: ChecksumAddress) -> None:
        self.vault_address = vault_address
        self.contract = VaultContract(
            address=vault_address, execution_client=execution_non_retry_client
        ).contract

    async def get_from_block(self) -> BlockNumber:
        checkpoint = CheckpointCrud().get_validators_checkpoint()
        if checkpoint is not None:
            return BlockNumber(checkpoint + 1)

        return settings.network_config.KEEPER_GENESIS_BLOCK

    # pylint: disable-next=unused-argument
    async def process_events(self, events: list[EventData], to_block: BlockNumber) -> None:
        validators = [
            VaultValidator(
                public_key=Web3.to_hex(event['args']['publicKey']),
                block_number=BlockNumber(event['blockNumber']),
            )
            for event in events
        ]
        VaultValidatorCrud().save_vault_validators(validators)


class VaultV2ValidatorsProcessor(VaultValidatorsProcessor):
    contract_event = 'V2ValidatorRegistered'

    async def get_from_block(self) -> BlockNumber:
        checkpoint = CheckpointCrud().get_validators_checkpoint()
        if checkpoint is not None:
            return BlockNumber(checkpoint + 1)

        return _v2_validators_genesis_block()


async def get_validators_start_index() -> int:
    latest_public_keys = await get_latest_network_validator_public_keys()
    validators_start_index = NetworkValidatorCrud().get_next_validator_index(
        list(latest_public_keys)
    )
    return validators_start_index


async def get_latest_network_validator_public_keys() -> Set[HexStr]:
    """Fetches the latest network validator public keys."""
    from_block = _get_network_validators_from_block()
    new_events = await validators_registry_contract.get_deposit_events(from_block=from_block)
    new_public_keys: Set[HexStr] = set()
    for event in new_events:
        validator = process_network_validator_event(
            event, settings.network_config.GENESIS_FORK_VERSION
        )
        if validator:
            new_public_keys.add(validator.public_key)

    return new_public_keys


async def get_latest_vault_v2_validator_public_keys(vault_address: ChecksumAddress) -> Set[HexStr]:
    """Fetches the latest vault v2 validator public keys registered after finalized block"""
    checkpoint = CheckpointCrud().get_validators_checkpoint()
    if checkpoint is not None:
        from_block = BlockNumber(checkpoint + 1)
    else:
        from_block = _v2_validators_genesis_block()
    vault_contract = VaultContract(vault_address)
    public_keys = await vault_contract.get_v2_validator_registered_public_keys(
        from_block=from_block
    )
    return set(public_keys)


def _v2_validators_genesis_block() -> BlockNumber:
    """The earliest block a `V2ValidatorRegistered` event can appear at."""
    network_config = settings.network_config
    return BlockNumber(max(network_config.KEEPER_GENESIS_BLOCK, network_config.PECTRA_BLOCK))


def process_network_validator_event(
    event: EventData, fork_version: bytes
) -> NetworkValidator | None:
    """
    Processes validator deposit event
    and returns its public key if the deposit is valid.
    """
    public_key = event['args']['pubkey']
    withdrawal_creds = event['args']['withdrawal_credentials']
    amount = struct.unpack('<Q', event['args']['amount'])[0]
    signature = event['args']['signature']
    if is_valid_deposit_data_signature(
        public_key, withdrawal_creds, signature, amount, fork_version
    ):
        return NetworkValidator(
            public_key=Web3.to_hex(public_key), block_number=BlockNumber(event['blockNumber'])
        )
    return None


async def scan_validators_events(block_number: BlockNumber, is_startup: bool) -> None:
    """Scans new vault and network validators for the given block number."""
    network_validators_processor: NetworkValidatorsStartupProcessor | NetworkValidatorsProcessor
    if is_startup:
        network_validators_processor = NetworkValidatorsStartupProcessor()
    else:
        network_validators_processor = NetworkValidatorsProcessor()

    network_validators_scanner = create_event_scanner(network_validators_processor)
    await network_validators_scanner.process_new_events(block_number)
    vault_validators_processor = VaultValidatorsProcessor(settings.vault)
    vault_validators_scanner = create_event_scanner(vault_validators_processor)
    await vault_validators_scanner.process_new_events(block_number)

    vault_v2_validators_processor = VaultV2ValidatorsProcessor(settings.vault)
    vault_v2_validators_scanner = create_event_scanner(vault_v2_validators_processor)
    await vault_v2_validators_scanner.process_new_events(block_number)

    CheckpointCrud().update_validators_checkpoint(block_number=block_number)


def create_event_scanner(processor: EventProcessor) -> EventScanner:
    return EventScanner(processor, max_chunk_size=settings.event_scanner_max_chunk_size)


def _get_network_validators_from_block() -> BlockNumber:
    checkpoint = CheckpointCrud().get_network_validators_checkpoint()
    if checkpoint is not None:
        return BlockNumber(checkpoint + 1)

    # No `max` with the genesis validators dump block: the dump may be newer than
    # a database that was last synced below it.
    last_validator = NetworkValidatorCrud().get_last_network_validator()
    if not last_validator:
        return settings.network_config.VALIDATORS_REGISTRY_GENESIS_BLOCK

    return BlockNumber(last_validator.block_number + 1)


def _save_network_validators(validators: list[NetworkValidator], to_block: BlockNumber) -> None:
    """Saves validators and advances the checkpoint in one transaction."""
    with transaction() as connection:
        NetworkValidatorCrud(connection).save_network_validators(validators)
        CheckpointCrud(connection).update_network_validators_checkpoint(to_block)
