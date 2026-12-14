import logging
from typing import Sequence, cast

from eth_typing import ChecksumAddress, HexStr
from multiproof.standard import MultiProof
from sw_utils import EventScanner, InterruptHandler, IpfsFetchClient, convert_to_mgno
from sw_utils.networks import GNO_NETWORKS
from sw_utils.typings import Bytes32, ProtocolConfig
from web3 import Web3
from web3.types import BlockNumber

from src.common.consensus import get_chain_finalized_head
from src.common.contracts import validators_registry_contract, vault_contract
from src.common.exceptions import NotEnoughOracleApprovalsError
from src.common.execution import build_gas_manager, get_protocol_config
from src.common.harvest import get_harvest_params
from src.common.metrics import metrics
from src.common.tasks import BaseTask
from src.common.typings import HarvestParams, OraclesApproval
from src.common.utils import RateLimiter, get_current_timestamp, log_verbose
from src.config.settings import DEPOSIT_AMOUNT, settings
from src.validators.builders_onboarding import (
    get_validators_start_index,
    is_validator_approvals_blocked,
    resolve_builders_onboarding,
)
from src.validators.database import (
    NetworkValidatorCrud,
    save_network_validators_with_checkpoint,
)
from src.validators.exceptions import (
    MissingDepositDataValidatorsException,
    ValidatorIndexUnknownError,
)
from src.validators.execution import (
    NetworkValidatorsProcessor,
    get_validators_from_deposit_data,
    get_withdrawable_assets,
)
from src.validators.keystores.base import BaseKeystore
from src.validators.metrics import update_unused_validator_keys_metric
from src.validators.register_validators import register_validators
from src.validators.relayer import RelayerAdapter
from src.validators.signing.common import (
    get_encrypted_exit_signature_shards,
    get_validators_proof,
)
from src.validators.typings import (
    ApprovalRequest,
    DepositData,
    NetworkValidator,
    Validator,
    ValidatorsRegistrationMode,
)
from src.validators.utils import send_approval_requests

logger = logging.getLogger(__name__)

# 4-byte block number + 20-byte vault address + 48-byte public key
VAULT_VALIDATOR_RECORD_SIZE = 72


class ValidatorsTask(BaseTask):
    def __init__(
        self,
        keystore: BaseKeystore | None,
        deposit_data: DepositData | None,
        relayer_adapter: RelayerAdapter | None,
    ):
        self.keystore = keystore
        self.deposit_data = deposit_data
        network_validators_processor = NetworkValidatorsProcessor()
        self.network_validators_scanner = EventScanner(network_validators_processor)
        self.relayer_adapter = relayer_adapter

    async def process_block(self, interrupt_handler: InterruptHandler) -> None:
        chain_state = await get_chain_finalized_head()

        # process new network validators
        await self.network_validators_scanner.process_new_events(chain_state.block_number)
        try:
            await resolve_builders_onboarding(chain_state)
        except Exception as e:  # pylint: disable=broad-exception-caught
            # Approvals stay blocked until resolved, other work must keep running
            logger.error('Failed to resolve builders onboarding, validator approvals stay blocked')
            log_verbose(e)

        if self.keystore and self.deposit_data:
            await update_unused_validator_keys_metric(
                keystore=self.keystore,
                deposit_data=self.deposit_data,
            )
        else:
            metrics.unused_validator_keys.labels(network=settings.network).set(0)
        # check and register new validators
        await process_validators(
            keystore=self.keystore,
            deposit_data=self.deposit_data,
            relayer_adapter=self.relayer_adapter,
        )


async def process_validators(
    keystore: BaseKeystore | None,
    deposit_data: DepositData | None,
    relayer_adapter: RelayerAdapter | None = None,
) -> HexStr | None:
    """
    Calculates vault assets, requests oracles approval, submits registration tx
    """
    try:
        return await _process_validators(keystore, deposit_data, relayer_adapter)
    except ValidatorIndexUnknownError:
        # The next validator index is unknown, wait for the next cycle
        logger.warning(
            'Skipping validators registration: the next validator index is unknown '
            'until builder deposits are onboarded at the Glamsterdam fork.'
        )
        return None


# pylint: disable-next=too-many-locals,too-many-return-statements,too-many-branches
async def _process_validators(
    keystore: BaseKeystore | None,
    deposit_data: DepositData | None,
    relayer_adapter: RelayerAdapter | None = None,
) -> HexStr | None:
    harvest_params = await get_harvest_params()
    validators_count = await get_validators_count_from_vault_assets(harvest_params)

    # Vault assets are reported above to keep the metric exported.
    if settings.disable_validator_registrations:
        return None

    if not validators_count:
        # not enough balance to register validators
        return None

    # Check if there is enough ETH to register the specified minimum number of validators
    if validators_count < settings.min_validators_registration:
        logger.debug(
            'Not enough ETH to register %d validators. Current balance allows for %d validators.',
            settings.min_validators_registration,
            validators_count,
        )
        return None

    # Cheap check, avoids the keystore and relayer work while the database already says blocked
    if is_validator_approvals_blocked():
        raise ValidatorIndexUnknownError()

    # get latest config
    protocol_config = await get_protocol_config()

    validators_batch_size = min(protocol_config.validators_approval_batch_limit, validators_count)
    validators_manager_signature: HexStr | None = None
    validators: Sequence[Validator]
    multi_proof: MultiProof[tuple[bytes, int]] | None

    if settings.validators_registration_mode == ValidatorsRegistrationMode.AUTO:
        validators = await get_validators_from_deposit_data(
            keystore=keystore,
            deposit_data=cast(DepositData, deposit_data),
            count=validators_batch_size,
        )
        if not validators:
            if not settings.disable_deposit_data_warnings:
                logger.warning(
                    'There are no available validators in the current deposit data '
                    'to proceed with registration. '
                    'To register additional validators, you must upload new deposit data.'
                )
            return None
        multi_proof = get_validators_proof(
            tree=cast(DepositData, deposit_data).tree,
            validators=validators,
        )
    else:
        try:
            validators_response = await cast(RelayerAdapter, relayer_adapter).get_validators(
                validators_batch_size, validators_total=validators_count
            )
        except MissingDepositDataValidatorsException:
            # Deposit data validators are required when using DVT Relayer
            if not settings.disable_deposit_data_warnings:
                logger.warning(
                    'There are no available validators in the current deposit data '
                    'to proceed with registration. '
                    'To register additional validators, you must upload new deposit data.'
                )
            return None

        validators = validators_response.validators
        if not validators:
            logger.debug('Waiting for relayer validators')
            return None
        validators_manager_signature = validators_response.validators_manager_signature
        multi_proof = validators_response.multi_proof

    gas_manager = build_gas_manager()
    if not await gas_manager.check_gas_price(high_priority=True):
        return None

    logger.info('Started registration of %d validator(s)', len(validators))

    oracles_request, oracles_approval = await poll_oracles_approval(
        keystore=keystore,
        validators=validators,
        multi_proof=multi_proof,
        validators_manager_signature=validators_manager_signature,
    )
    validators_registry_root = Bytes32(Web3.to_bytes(hexstr=oracles_request.validators_root))

    tx_hash = await register_validators(
        approval=oracles_approval,
        multi_proof=multi_proof,
        validators=validators,
        harvest_params=harvest_params,
        validators_registry_root=validators_registry_root,
        validators_manager_signature=validators_manager_signature,
    )
    if tx_hash:
        pub_keys = ', '.join([val.public_key for val in validators])
        logger.info('Successfully registered validator(s) with public key(s) %s', pub_keys)

    return tx_hash


async def poll_oracles_approval(
    keystore: BaseKeystore | None,
    validators: Sequence[Validator],
    multi_proof: MultiProof[tuple[bytes, int]] | None = None,
    validators_manager_signature: HexStr | None = None,
) -> tuple[ApprovalRequest, OraclesApproval]:
    """
    Polls oracles for approval of validator registration
    """
    previous_registry_root: Bytes32 | None = None
    oracles_request: ApprovalRequest | None = None
    protocol_config = await get_protocol_config()
    deadline: int | None = None

    approvals_min_interval = 1
    rate_limiter = RateLimiter(approvals_min_interval)

    while True:
        # Keep min interval between requests
        await rate_limiter.ensure_interval()

        # Create new approvals request or reuse the previous one
        current_registry_root = await validators_registry_contract.get_registry_root()
        logger.debug('Fetched validators registry root: %s', Web3.to_hex(current_registry_root))

        current_timestamp = get_current_timestamp()
        if (
            oracles_request is None
            or previous_registry_root is None
            or previous_registry_root != current_registry_root
            or deadline is None
            or deadline <= current_timestamp
        ):
            deadline = current_timestamp + protocol_config.signature_validity_period

            oracles_request = await create_approval_request(
                protocol_config=protocol_config,
                keystore=keystore,
                validators=validators,
                registry_root=current_registry_root,
                multi_proof=multi_proof,
                deadline=deadline,
                validators_manager_signature=validators_manager_signature,
            )
        previous_registry_root = current_registry_root

        # Send approval requests
        try:
            oracles_approval = await send_approval_requests(protocol_config, oracles_request)
            return oracles_request, oracles_approval
        except NotEnoughOracleApprovalsError as e:
            logger.error(
                'Not enough oracle approvals for validator registration: %d. Threshold is %d.',
                e.num_votes,
                e.threshold,
            )


async def get_validators_count_from_vault_assets(harvest_params: HarvestParams | None) -> int:
    vault_balance = await get_withdrawable_assets(harvest_params)
    if settings.network in GNO_NETWORKS:
        # apply GNO -> mGNO exchange rate
        vault_balance = convert_to_mgno(vault_balance)

    metrics.stakeable_assets.labels(network=settings.network).set(int(vault_balance))

    # calculate number of validators that can be registered
    validators_count = vault_balance // DEPOSIT_AMOUNT
    return validators_count


# pylint: disable-next=too-many-arguments,too-many-locals
async def create_approval_request(
    protocol_config: ProtocolConfig,
    keystore: BaseKeystore | None,
    validators: Sequence[Validator],
    registry_root: Bytes32,
    multi_proof: MultiProof[tuple[bytes, int]] | None,
    deadline: int,
    validators_manager_signature: HexStr | None,
) -> ApprovalRequest:
    """Generate validator registration request data"""

    # get next validator index for exit signature
    validators_start_index = await get_validators_start_index()
    logger.debug('Next validator index for exit signature: %d', validators_start_index)

    proof, proof_flags, proof_indexes = None, None, None

    if multi_proof:
        proof = multi_proof.proof
        proof_flags = multi_proof.proof_flags
        proof_indexes = [leaf[1] for leaf in multi_proof.leaves]

    # get exit signature shards
    request = ApprovalRequest(
        validator_index=validators_start_index,
        vault_address=settings.vault,
        validators_root=Web3.to_hex(registry_root),
        public_keys=[],
        deposit_signatures=[],
        public_key_shards=[],
        exit_signature_shards=[],
        proof=proof,
        proof_flags=proof_flags,
        proof_indexes=proof_indexes,
        deadline=deadline,
        validators_manager_signature=validators_manager_signature,
    )

    for validator_index, validator in enumerate(validators, validators_start_index):
        shards = validator.exit_signature_shards

        if not shards:
            shards = await get_encrypted_exit_signature_shards(
                keystore=keystore,
                public_key=validator.public_key,
                validator_index=validator_index,
                protocol_config=protocol_config,
                exit_signature=validator.exit_signature,
            )

        if not shards:
            logger.warning(
                'Failed to get exit signature shards for validator %s', validator.public_key
            )
            break

        request.public_keys.append(validator.public_key)
        request.deposit_signatures.append(validator.signature)
        request.public_key_shards.append(shards.public_keys)
        request.exit_signature_shards.append(shards.exit_signatures)

    return request


async def load_genesis_validators() -> None:
    """
    Load consensus network validators from the ipfs dump.
    Used to speed up service startup
    """
    checkpoints = settings.network_config.CHECKPOINTS
    ipfs_hash = checkpoints.GENESIS_VALIDATORS_IPFS_HASH
    if not (NetworkValidatorCrud().get_last_network_validator() is None and ipfs_hash):
        return

    data = await _fetch_ipfs_dump(ipfs_hash)
    genesis_validators: list[NetworkValidator] = []
    logger.info('Loading genesis validators...')
    for i in range(0, len(data), 52):
        genesis_validators.append(
            NetworkValidator(
                public_key=Web3.to_hex(data[i + 4 : i + 52]),
                block_number=BlockNumber(int.from_bytes(data[i : i + 4], 'big')),
            )
        )

    save_network_validators_with_checkpoint(
        genesis_validators, checkpoints.GENESIS_VALIDATORS_LAST_BLOCK
    )
    logger.info('Loaded %d genesis validators', len(genesis_validators))


async def fetch_vault_validators_public_keys(to_block: BlockNumber) -> list[HexStr]:
    """
    Fetches the public keys of the validators registered in the vault up to `to_block`.

    Validators registered up to `VAULT_VALIDATORS_LAST_BLOCK` are read from the network-wide
    ipfs dump, the rest from the vault contract events.
    """
    checkpoints = settings.network_config.CHECKPOINTS
    from_block = settings.network_config.KEEPER_GENESIS_BLOCK
    public_keys: list[HexStr] = []
    if checkpoints.VAULT_VALIDATORS_IPFS_HASH and checkpoints.VAULT_VALIDATORS_LAST_BLOCK:
        logger.info('Downloading vault validators data from IPFS...')
        data = await _fetch_ipfs_dump(checkpoints.VAULT_VALIDATORS_IPFS_HASH)
        public_keys.extend(
            _parse_vault_validators_dump(
                data, settings.vault, checkpoints.VAULT_VALIDATORS_LAST_BLOCK
            )
        )
        from_block = BlockNumber(checkpoints.VAULT_VALIDATORS_LAST_BLOCK + 1)

    public_keys.extend(
        await vault_contract.get_registered_validators_public_keys(
            from_block=from_block,
            to_block=to_block,
        )
    )
    return public_keys


def _parse_vault_validators_dump(
    data: bytes, vault_address: ChecksumAddress, last_block: BlockNumber
) -> list[HexStr]:
    """
    Extracts the vault's validators public keys from the network-wide dump.

    Record layout, ascending by block number:
    4-byte big-endian block number | 20-byte vault address | 48-byte public key
    """
    if not data or len(data) % VAULT_VALIDATOR_RECORD_SIZE:
        raise ValueError(f'Malformed vault validators dump: {len(data)} bytes')

    vault_bytes = Web3.to_bytes(hexstr=vault_address)
    view = memoryview(data)
    public_keys: list[HexStr] = []
    previous_block = 0

    for offset in range(0, len(data), VAULT_VALIDATOR_RECORD_SIZE):
        block_number = int.from_bytes(view[offset : offset + 4], 'big')
        if block_number < previous_block:
            raise ValueError('Vault validators dump is not sorted by block number')
        if block_number > last_block:
            raise ValueError(
                f'Vault validators dump contains block {block_number} '
                f'above its last block {last_block}'
            )
        previous_block = block_number

        if view[offset + 4 : offset + 24] != vault_bytes:
            continue

        public_keys.append(Web3.to_hex(bytes(view[offset + 24 : offset + 72])))

    return public_keys


async def _fetch_ipfs_dump(ipfs_hash: str) -> bytes:
    ipfs_fetch_client = IpfsFetchClient(
        ipfs_endpoints=settings.ipfs_fetch_endpoints,
        timeout=settings.genesis_validators_ipfs_timeout,
        retry_timeout=settings.genesis_validators_ipfs_retry_timeout,
    )
    return await ipfs_fetch_client.fetch_bytes(ipfs_hash)
