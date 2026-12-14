import logging
import struct
from multiprocessing import Pool
from typing import Sequence, Set

from eth_typing import BlockNumber, HexStr
from sw_utils import FAR_FUTURE_EPOCH, EventProcessor, is_valid_deposit_data_signature
from web3 import Web3
from web3.types import EventData, Wei

from src.common.clients import execution_non_retry_client
from src.common.contracts import (
    ValidatorsRegistryContract,
    multicall_contract,
    validators_registry_contract,
    vault_contract,
)
from src.common.typings import HarvestParams
from src.common.utils import calc_slot_by_block_number
from src.common.vault import Vault
from src.config.settings import DEPOSIT_AMOUNT, settings
from src.harvest.execution import get_update_state_calls
from src.validators.database import (
    CheckpointCrud,
    NetworkValidatorCrud,
    save_network_validators_with_checkpoint,
)
from src.validators.keystores.base import BaseKeystore
from src.validators.typings import (
    BuilderDeposit,
    DepositData,
    NetworkValidator,
    Validator,
)

BUILDER_WITHDRAWAL_PREFIX = b'\xb0'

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
        validators, builder_deposits = await self._process_deposit_events(events)
        builder_deposits = _exclude_counted_builder_deposits(
            builder_deposits, validators=validators
        )
        if builder_deposits:
            logger.warning(
                'Found %d builder deposit(s) made before Glamsterdam: %s. '
                'Validator approvals are blocked until the Glamsterdam fork.',
                len(builder_deposits),
                [d.public_key for d in builder_deposits],
            )
        save_network_validators_with_checkpoint(validators, to_block, builder_deposits)

    async def _process_deposit_events(
        self, events: list[EventData]
    ) -> tuple[list[NetworkValidator], list[BuilderDeposit]]:
        return await process_network_validator_events(events)


class NetworkValidatorsStartupProcessor(NetworkValidatorsProcessor):
    """Use multiprocessing event processor"""

    async def _process_deposit_events(
        self, events: list[EventData]
    ) -> tuple[list[NetworkValidator], list[BuilderDeposit]]:
        return await process_network_validator_events_multiprocessing(events)


async def get_latest_deposits() -> tuple[Set[HexStr], list[BuilderDeposit]]:
    """
    Processes deposit events not yet saved by the scanner.
    Returns public keys of new validators and builder deposits affecting validator index.
    """
    from_block = _get_network_validators_from_block()
    new_events = await validators_registry_contract.events.DepositEvent.get_logs(
        from_block=from_block
    )
    new_validators, builder_deposits = await process_network_validator_events(new_events)
    builder_deposits = _exclude_counted_builder_deposits(
        builder_deposits, validators=new_validators
    )
    return {v.public_key for v in new_validators}, builder_deposits


async def process_network_validator_events(
    events: list[EventData],
) -> tuple[list[NetworkValidator], list[BuilderDeposit]]:
    """
    Processes `ValidatorsRegistry` deposit events.
    Returns valid validators and builder deposits.
    Multiprocessing version works slowly on small blocks ranges.

    A valid 0xB0 deposit made before Glamsterdam is a builder deposit:
    it may become a builder at the fork, see `src.validators.builders_onboarding`.
    After Glamsterdam it is a regular validator deposit.
    """
    parsed_validators = [
        process_network_validator_event(event, settings.network_config.GENESIS_FORK_VERSION)
        for event in events
    ]
    return await _split_builder_deposits(events, parsed_validators)


async def process_network_validator_events_multiprocessing(
    events: list[EventData],
) -> tuple[list[NetworkValidator], list[BuilderDeposit]]:
    """
    Same as `process_network_validator_events`.
    Use multiprocessing to speed up operator startup.
    """
    with Pool(processes=settings.pool_size) as pool:
        results = [
            pool.apply_async(
                process_network_validator_event,
                [event, settings.network_config.GENESIS_FORK_VERSION],
            )
            for event in events
        ]
        for result in results:
            result.wait()
        parsed_validators = [result.get() for result in results]
    return await _split_builder_deposits(events, parsed_validators)


def process_network_validator_event(
    event: EventData, fork_version: bytes
) -> NetworkValidator | None:
    """
    Processes validator deposit event
    and returns its public key if the deposit is valid.
    """
    public_key = event['args']['pubkey']
    withdrawal_creds = event['args']['withdrawal_credentials']
    amount_gwei = struct.unpack('<Q', event['args']['amount'])[0]
    signature = event['args']['signature']
    if is_valid_deposit_data_signature(
        public_key, withdrawal_creds, signature, amount_gwei, fork_version
    ):
        return NetworkValidator(
            public_key=Web3.to_hex(public_key), block_number=BlockNumber(event['blockNumber'])
        )
    return None


async def get_withdrawable_assets(harvest_params: HarvestParams | None) -> Wei:
    """Fetches vault's available assets for staking."""
    before_update_assets = await vault_contract.functions.withdrawableAssets().call()

    if harvest_params is None:
        return before_update_assets

    calls = await get_update_state_calls(harvest_params)
    withdrawable_assets_call = vault_contract.encode_abi(fn_name='withdrawableAssets', args=[])
    calls.append((vault_contract.address, withdrawable_assets_call))

    _, multicall = await multicall_contract.aggregate(calls)
    after_update_assets = Web3.to_int(multicall[-1])

    before_update_validators = before_update_assets // DEPOSIT_AMOUNT
    after_update_validators = after_update_assets // DEPOSIT_AMOUNT
    if before_update_validators != after_update_validators:
        return Wei(after_update_assets)

    return Wei(before_update_assets)


async def get_validators_from_deposit_data(
    keystore: BaseKeystore | None,
    deposit_data: DepositData,
    count: int,
    run_check_deposit_data_root: bool = True,
) -> Sequence[Validator]:
    """Fetches vault's available validators."""
    if run_check_deposit_data_root:
        try:
            await check_deposit_data_root(deposit_data.tree.root)
        except RuntimeError:
            if settings.disable_deposit_data_warnings:
                return []
            raise

    start_index = await Vault().get_validators_index()
    validators: list[Validator] = []

    for validator in deposit_data.validators[start_index : start_index + count]:
        if keystore and validator.public_key not in keystore:
            if not settings.disable_deposit_data_warnings:
                logger.warning(
                    'Cannot find validator with public key %s in keystores.',
                    validator.public_key,
                )
            break

        if NetworkValidatorCrud().is_validator_registered(validator.public_key):
            logger.warning(
                'Validator with public key %s is already registered.'
                ' You must upload new deposit data.',
                validator.public_key,
            )
            break

        validators.append(validator)

    return validators


async def check_deposit_data_root(deposit_data_root: str) -> None:
    """Checks whether deposit data root matches validators root in Vault."""

    vault_deposit_data_root = await Vault().get_validators_root()
    if deposit_data_root != Web3.to_hex(vault_deposit_data_root):
        raise RuntimeError(
            "Deposit data tree root and vault's validators root don't match."
            ' Have you updated vault deposit data?'
        )


def _exclude_counted_builder_deposits(
    builder_deposits: list[BuilderDeposit],
    validators: list[NetworkValidator],
) -> list[BuilderDeposit]:
    """
    Leaves out builder deposits for public keys that are already counted as validators:
    such a deposit tops up the validator, so the validator index is not affected.
    """
    counted_public_keys = {v.public_key for v in validators}
    counted_public_keys |= NetworkValidatorCrud().get_registered_public_keys(
        [d.public_key for d in builder_deposits]
    )
    return [d for d in builder_deposits if d.public_key not in counted_public_keys]


async def _split_builder_deposits(
    events: list[EventData], parsed_validators: list[NetworkValidator | None]
) -> tuple[list[NetworkValidator], list[BuilderDeposit]]:
    """
    Splits valid deposits into validators and builder deposits.
    Runs in the main process: the fork check calls the execution client.
    """
    validators: list[NetworkValidator] = []
    builder_deposits: list[BuilderDeposit] = []
    for event, validator in zip(events, parsed_validators):
        if validator is None:
            continue

        if _is_builder_withdrawal_credentials(
            event['args']['withdrawal_credentials']
        ) and not await _is_glamsterdam_block(validator.block_number):
            builder_deposits.append(
                BuilderDeposit(public_key=validator.public_key, block_number=validator.block_number)
            )
            continue

        validators.append(validator)

    return validators, builder_deposits


def _is_builder_withdrawal_credentials(withdrawal_credentials: bytes) -> bool:
    return withdrawal_credentials[:1] == BUILDER_WITHDRAWAL_PREFIX


async def _is_glamsterdam_block(block_number: BlockNumber) -> bool:
    """Whether the execution block is processed by Glamsterdam consensus rules."""
    if settings.network_config.GLAMSTERDAM_EPOCH == FAR_FUTURE_EPOCH:
        # Glamsterdam is not scheduled, skip the execution client call
        return False
    return await calc_slot_by_block_number(block_number) >= settings.network_config.GLAMSTERDAM_SLOT


def _get_network_validators_from_block() -> BlockNumber:
    checkpoint = CheckpointCrud().get_network_validators_checkpoint()
    if checkpoint is not None:
        return BlockNumber(checkpoint + 1)

    # TODO: remove the fallback once all databases have the checkpoint.
    # No `max` with the genesis validators dump block: the dump may be newer than
    # a database that was last synced below it.
    last_validator = NetworkValidatorCrud().get_last_network_validator()
    if not last_validator:
        return settings.network_config.VALIDATORS_REGISTRY_GENESIS_BLOCK

    return BlockNumber(last_validator.block_number + 1)
