import logging
import time

from eth_typing import ChecksumAddress, HexStr
from sw_utils import (
    GNO_NETWORKS,
    InterruptHandler,
    convert_to_mgno,
    is_meta_vault_upgraded_to_release,
)
from sw_utils.networks import ContractReleaseVersion
from web3 import Web3

from src.common.contracts import VaultContract, VaultEncoder, multicall_contract
from src.common.execution import check_gas_price
from src.common.graph import wait_for_graph_node_sync
from src.common.tasks import BaseTask
from src.common.typings import ExitRequest
from src.common.utils import error_verbose, format_error
from src.config.settings import settings
from src.meta_vault.contracts import (
    MetaVaultContract,
    MetaVaultEncoder,
    SubVaultsRegistryContract,
    SubVaultsRegistryEncoder,
)
from src.meta_vault.exceptions import ClaimDelayNotPassedException
from src.meta_vault.graph import (
    graph_get_exit_requests_for_meta_vault,
    graph_get_vaults,
)
from src.meta_vault.typings import ContractCall, SubVaultExitRequest, Vault
from src.reward_splitter.tasks import claim_reward_splitters

logger = logging.getLogger(__name__)

# Max claim delay across vault versions (24 hours) plus 1 hour for the subgraph
# to update `isClaimable` after the delay ends.
EXIT_REQUEST_OVERDUE_SECONDS = 25 * 60 * 60


class ProcessMetaVaultTask(BaseTask):
    def __init__(
        self,
        vaults: list[ChecksumAddress],
    ):
        self.vaults = vaults

    async def process_block(self, interrupt_handler: InterruptHandler) -> None:
        """
        Processes each meta vault in the configured list.
        - Updates the state for the entire tree of each meta vault.
        - Deposits to sub vaults of each updated tree if there are withdrawable assets.
        """
        # check current gas prices
        if not await check_gas_price():
            return

        updated_meta_vaults = await update_meta_vaults_state(self.vaults)

        for vault in updated_meta_vaults:
            # Refresh the meta vaults map to include updates
            # made by previous meta vault transactions
            logger.info('Fetching meta vaults')
            meta_vaults_map = await graph_get_vaults(
                is_meta_vault=True,
            )
            try:
                await deposit_to_meta_vault_tree(
                    root_meta_vault=meta_vaults_map[vault], meta_vaults_map=meta_vaults_map
                )
            except Exception:
                logger.exception('Failed to process meta vault tree for vault %s', vault)

        # Claim fee splitter rewards on behalf of the shareholders.
        # The meta vault state was already refreshed by the tree update above,
        # so the splitter-side updateVaultState call is skipped.
        if settings.claim_fee_splitter:
            await claim_reward_splitters(vaults=self.vaults, update_vault_state=False)


async def update_meta_vaults_state(meta_vaults: list[ChecksumAddress]) -> list[ChecksumAddress]:
    """
    Update state of every meta vault tree in ``meta_vaults``, bottom-up.
    Failures are logged and leave the meta vault stale.
    Returns the meta vaults whose tree state was updated.
    """
    updated_meta_vaults: list[ChecksumAddress] = []
    for vault in meta_vaults:
        # Refresh the meta vaults map to include updates
        # made by previous meta vault transactions
        logger.info('Fetching meta vaults')
        meta_vaults_map = await graph_get_vaults(
            is_meta_vault=True,
        )
        root_meta_vault = meta_vaults_map.get(vault)
        if root_meta_vault is None:
            logger.error('Meta vault %s not found in subgraph', vault)
            continue
        if not is_meta_vault_upgraded_to_release(
            network=settings.network,
            vault_address=vault,
            vault_version=root_meta_vault.version,
            release_version=ContractReleaseVersion.V5,
        ):
            logger.warning(
                'Meta vault %s is not upgraded to contracts release v5, skipping processing',
                vault,
            )
            continue
        if not root_meta_vault.sub_vaults:
            logger.info('Meta vault %s has no sub vaults. Skipping.', vault)
            continue

        logger.info('Processing meta vault: %s', vault)
        try:
            await meta_vault_tree_update_state(
                root_meta_vault=root_meta_vault,
                meta_vaults_map=meta_vaults_map,
            )
        except ClaimDelayNotPassedException as e:
            _log_claim_delay_not_passed(meta_vault=vault, e=e)
            continue
        except Exception as e:  # pylint: disable=broad-except
            error_verbose(
                'Failed to update meta vault tree state for vault %s: %s', vault, format_error(e)
            )
            continue
        updated_meta_vaults.append(vault)
    return updated_meta_vaults


def _log_claim_delay_not_passed(
    meta_vault: ChecksumAddress, e: ClaimDelayNotPassedException
) -> None:
    if time.time() > e.exit_request.timestamp + EXIT_REQUEST_OVERDUE_SECONDS:
        logger.error(
            'Can not process meta vault %s because exit request with position ticket %s '
            'in vault %s is still not claimable although the claim delay has passed',
            meta_vault,
            e.exit_request.position_ticket,
            e.exit_request.vault,
        )
    else:
        logger.warning(
            'Can not process meta vault %s because claim delay for exit request with '
            'position ticket %s in vault %s has not passed yet',
            meta_vault,
            e.exit_request.position_ticket,
            e.exit_request.vault,
        )


async def deposit_to_meta_vault_tree(
    root_meta_vault: Vault,
    meta_vaults_map: dict[ChecksumAddress, Vault],
) -> None:
    """
    Deposit to sub vaults for a single meta vault tree with up-to-date state.
    """
    # Deposit to sub vaults for the entire meta vault tree (top-down order)
    meta_vault_addresses = get_meta_vault_addresses_bottom_up(
        root_meta_vault=root_meta_vault,
        meta_vaults_map=meta_vaults_map,
    )
    # Reverse to get top-down order: root deposits first, then nested meta vaults
    for meta_vault_address in reversed(meta_vault_addresses):
        await process_deposit_to_sub_vaults(meta_vault_address=meta_vault_address)


async def meta_vault_tree_update_state(
    root_meta_vault: Vault,
    meta_vaults_map: dict[ChecksumAddress, Vault],
) -> None:
    """
    Traverse the meta vault tree in bottom-up order and update the state for each meta vault.
    This ensures that sub vaults are updated before their parent meta vaults.
    """
    meta_vault_addresses = get_meta_vault_addresses_bottom_up(
        root_meta_vault=root_meta_vault,
        meta_vaults_map=meta_vaults_map,
    )

    # Update each meta vault in bottom-up order
    for meta_vault_address in meta_vault_addresses:
        meta_vault = meta_vaults_map[meta_vault_address]
        if not meta_vault.can_harvest:
            logger.info(
                'Meta vault %s is not harvestable, skipping state update', meta_vault.address
            )
            continue
        await meta_vault_update_state(
            meta_vault=meta_vault,
        )


def get_meta_vault_addresses_bottom_up(
    root_meta_vault: Vault,
    meta_vaults_map: dict[ChecksumAddress, Vault],
) -> list[ChecksumAddress]:
    stack = [root_meta_vault.address]
    meta_vaults: list[ChecksumAddress] = []

    while stack:
        # Take the last meta vault
        meta_vault_address = stack.pop()
        meta_vault = meta_vaults_map[meta_vault_address]

        for sub_vault in meta_vault.sub_vaults:
            if sub_vault in meta_vaults_map:
                stack.append(sub_vault)

        meta_vaults.append(meta_vault.address)

    # Return in bottom-up order
    return meta_vaults[::-1]


async def meta_vault_update_state(
    meta_vault: Vault,
) -> None:
    """
    Update the state for the root meta vault.
    Assuming all its meta sub vaults have already been updated.
    """
    calls_with_description = await _get_meta_vault_update_state_calls(
        meta_vault=meta_vault,
    )

    calls: list[tuple[ChecksumAddress, HexStr]] = []
    tx_steps: list[str] = []

    # Filter out calls for vaults that have already been updated
    for c in calls_with_description:
        calls.append((c.address, c.data))
        tx_steps.append(c.description)

    if not calls:
        logger.info('Meta vault %s state is up-to-date, no updates needed', meta_vault.address)
        return None

    # Submit the transaction
    logger.info(
        'Submitting transaction to update state for meta vault tree %s',
        meta_vault.address,
    )
    logger.info('Transaction steps: \n%s', '\n'.join(tx_steps))

    tx_receipt = await multicall_contract.tx_aggregate(calls)
    if tx_receipt is None:
        raise RuntimeError('Failed to confirm meta vault state update tx')

    tx_hash = Web3.to_hex(tx_receipt['transactionHash'])
    logger.info('Transaction %s confirmed', tx_hash)
    await wait_for_graph_node_sync(tx_receipt['blockNumber'])


async def _get_meta_vault_update_state_calls(
    meta_vault: Vault,
) -> list[ContractCall]:
    """
    Get state update calls for a single meta vault and its sub vaults.
    Skips meta vaults among sub vaults.
    Each call is a tuple of (vault_address, call_data, description).
    """
    logger.info('Getting state update calls for meta vault %s', meta_vault.address)

    # Get sub vaults
    sub_vaults = await graph_get_vaults(
        vaults=meta_vault.sub_vaults,
    )
    sub_vaults_to_harvest: list[ChecksumAddress] = []
    calls: list[ContractCall] = []

    # Vault contract
    vault_encoder = VaultEncoder()

    # Filter harvestable sub vaults and prepare calls for updating their state
    for sub_vault in sub_vaults.values():
        if not sub_vault.can_harvest:
            logger.info('Sub vault %s is not harvestable, skipping', sub_vault.address)
            continue

        # Handle nested meta vaults separately
        if sub_vault.is_meta_vault:
            logger.info('Sub vault %s is a meta vault, skipping', sub_vault.address)
            continue

        logger.info('Getting state update call for sub vault %s', sub_vault.address)
        sub_vaults_to_harvest.append(sub_vault.address)
        calls.append(
            ContractCall(
                address=sub_vault.address,
                data=vault_encoder.update_state(
                    sub_vault.harvest_params,
                ),
                description=f'Update state for sub vault {sub_vault.address}',
            )
        )

    # Meta vault contract
    meta_vault_contract = MetaVaultContract(
        address=meta_vault.address,
    )

    # Collect claimable exit requests for the sub vaults
    sub_vault_exit_requests = await get_claimable_sub_vault_exit_requests(
        meta_vault_contract=meta_vault_contract
    )
    meta_vault_encoder = MetaVaultEncoder()

    # Claim sub vaults exited assets (handled by the sub vaults registry)
    if sub_vault_exit_requests:
        logger.info(
            'Meta vault %s has %d sub vault exit requests to claim',
            meta_vault.address,
            len(sub_vault_exit_requests),
        )
        sub_vaults_registry_address = await meta_vault_contract.sub_vaults_registry()
        calls.append(
            ContractCall(
                address=sub_vaults_registry_address,
                data=SubVaultsRegistryEncoder().claim_sub_vaults_exited_assets(
                    sub_vault_exit_requests
                ),
                description=f'Claim {len(sub_vault_exit_requests)} sub vault exit requests '
                f'for meta vault {meta_vault.address}',
            )
        )
    else:
        logger.info('No sub vault exit requests to claim for meta vault %s', meta_vault.address)

    # Update meta vault itself
    calls.append(
        ContractCall(
            address=meta_vault.address,
            data=meta_vault_encoder.update_state(meta_vault.harvest_params),
            description=f'Update state for meta vault {meta_vault.address}',
        ),
    )
    return calls


async def get_claimable_sub_vault_exit_requests(
    meta_vault_contract: MetaVaultContract,
) -> list[SubVaultExitRequest]:
    """
    Get claimable exit requests for the given sub vaults.
    """
    meta_vault_address = meta_vault_contract.contract_address
    vault_to_exit_requests = await graph_get_exit_requests_for_meta_vault(
        meta_vault=meta_vault_address,
    )
    exit_requests: list[ExitRequest] = flatten_exit_requests(vault_to_exit_requests)
    ensure_claim_delay_passed(exit_requests)

    sub_vault_exit_requests = [
        SubVaultExitRequest.from_exit_request(exit_request) for exit_request in exit_requests
    ]

    await fix_exit_queue_indexes(sub_vault_exit_requests=sub_vault_exit_requests)
    return [r for r in sub_vault_exit_requests if r.has_exit_queue_index]


def flatten_exit_requests(
    vault_to_exit_requests: dict[ChecksumAddress, list[ExitRequest]],
) -> list[ExitRequest]:
    """
    Flatten a mapping from vault address to list of ExitRequest objects
    into a single list of ExitRequest objects.
    """
    res: list[ExitRequest] = []
    for exit_requests in vault_to_exit_requests.values():
        res.extend(exit_requests)
    return res


def ensure_claim_delay_passed(exit_requests: list[ExitRequest]) -> None:
    """
    Ensure that the claim delay has passed for all exit requests.
    Raises ClaimDelayNotPassedException if any exit request is still waiting for claim delay.
    """
    for exit_request in exit_requests:
        if exit_request.is_waiting_for_claim_delay:
            raise ClaimDelayNotPassedException(exit_request)


async def fix_exit_queue_indexes(sub_vault_exit_requests: list[SubVaultExitRequest]) -> None:
    """
    The exit queue index is updated by the Subgraph when sufficient funds are available
    to fulfill an exit request.
    Exit queue index may be null in the case when updateState just happened,
    and the Subgraph has not yet indexed the change.

    This function updates any sub vault exit requests that have
    a null exit queue index by fetching the correct value from the contract.
    """
    for sub_vault_exit_request in sub_vault_exit_requests:
        if sub_vault_exit_request.exit_queue_index is not None:
            continue
        sub_vault_contract = VaultContract(sub_vault_exit_request.vault)
        exit_queue_index = await sub_vault_contract.get_exit_queue_index(
            sub_vault_exit_request.position_ticket
        )
        if exit_queue_index == -1:
            continue
        logger.info(
            'Fixing exit queue index for vault %s position ticket %s',
            sub_vault_exit_request.vault,
            sub_vault_exit_request.position_ticket,
        )
        sub_vault_exit_request.exit_queue_index = exit_queue_index


async def process_deposit_to_sub_vaults(meta_vault_address: ChecksumAddress) -> None:
    meta_vault_contract = MetaVaultContract(
        address=meta_vault_address,
    )
    withdrawable_assets = await meta_vault_contract.withdrawable_assets()

    logger.info(
        'Meta vault %s has withdrawable assets: %.2f %s',
        meta_vault_address,
        Web3.from_wei(withdrawable_assets, 'ether'),
        settings.network_config.VAULT_BALANCE_SYMBOL,
    )

    if settings.network in GNO_NETWORKS:
        withdrawable_assets = convert_to_mgno(withdrawable_assets)

    if withdrawable_assets < Web3.to_wei(settings.meta_vault_min_deposit_amount_gwei, 'gwei'):
        return

    logger.info('Depositing to sub vaults for meta vault %s', meta_vault_address)
    sub_vaults_registry_address = await meta_vault_contract.sub_vaults_registry()
    sub_vaults_registry_contract = SubVaultsRegistryContract(sub_vaults_registry_address)
    tx_receipt = await sub_vaults_registry_contract.deposit_to_sub_vaults()
    if tx_receipt is None:
        raise RuntimeError('Failed to confirm deposit to sub vaults tx')

    tx_hash = Web3.to_hex(tx_receipt['transactionHash'])
    logger.info('Transaction %s confirmed', tx_hash)
    await wait_for_graph_node_sync(tx_receipt['blockNumber'])
