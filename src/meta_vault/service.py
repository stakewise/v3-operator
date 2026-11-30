import logging
from collections import defaultdict, deque

from eth_typing import BlockNumber, ChecksumAddress
from sw_utils import memoize
from sw_utils.networks import META_VAULT_IDS
from web3.exceptions import ContractCustomError, ContractLogicError
from web3.types import Wei

from src.common.contracts import VaultContract
from src.common.utils import format_error
from src.meta_vault.contracts import MetaVaultContract, SubVaultsRegistryContract
from src.meta_vault.typings import SubVaultRedemption

logger = logging.getLogger(__name__)


async def distribute_meta_vault_redemption_assets(
    vault_to_redemption_assets: dict[ChecksumAddress, Wei],
    block_number: BlockNumber | None = None,
) -> dict[ChecksumAddress, Wei]:
    """
    Distribute redemption assets of meta vaults across their entire sub-vault tree.

    ``vault_to_redemption_assets`` maps vaults, possibly including meta vaults,
    to their redemption assets.

    Returns a mapping of vaults to redemption assets that contains leaf vaults,
    root meta vaults and all intermediary meta sub-vaults.

    A meta vault can be reached more than once, when it:

    - has its own redemptions and is a sub vault of another meta vault, or
    - is a sub vault of several meta vaults.

    The contract deducts the meta vault's withdrawable assets on every
    calculateSubVaultsRedemptions call. To deduct them once, each meta vault is split:

    - exactly once, with its total redemption assets;
    - only after all its parent meta vaults have been split (top-down order).
    """
    result: defaultdict[ChecksumAddress, Wei] = defaultdict(lambda: Wei(0))
    for vault, assets in vault_to_redemption_assets.items():
        result[vault] = Wei(result[vault] + assets)

    registries, meta_vault_to_sub_vaults = await _get_meta_vaults_tree(
        [vault for vault, assets in vault_to_redemption_assets.items() if assets > 0],
        block_number=block_number,
    )

    # Split meta vaults top-down: a meta vault is ready once all its parents are split.
    parents_left = {meta_vault: 0 for meta_vault in meta_vault_to_sub_vaults}
    for sub_vaults in meta_vault_to_sub_vaults.values():
        for sub_vault in sub_vaults:
            if sub_vault in parents_left:
                parents_left[sub_vault] += 1

    ready = deque(meta_vault for meta_vault, count in parents_left.items() if count == 0)
    while ready:
        meta_vault = ready.popleft()
        if result[meta_vault] > 0:
            sub_vaults_redemptions = await _calculate_sub_vaults_redemptions(
                meta_vault=meta_vault,
                registry=registries[meta_vault],
                assets_to_redeem=result[meta_vault],
                block_number=block_number,
            )
            for redemption in sub_vaults_redemptions:
                result[redemption.vault] = Wei(result[redemption.vault] + redemption.assets)

        for sub_vault in meta_vault_to_sub_vaults[meta_vault]:
            if sub_vault in parents_left:
                parents_left[sub_vault] -= 1
                if parents_left[sub_vault] == 0:
                    ready.append(sub_vault)

    return dict(result)


async def _calculate_sub_vaults_redemptions(
    meta_vault: ChecksumAddress,
    registry: SubVaultsRegistryContract,
    assets_to_redeem: Wei,
    block_number: BlockNumber | None = None,
) -> list[SubVaultRedemption]:
    """Split the meta vault's redemption assets across its direct sub vaults.

    Error handling:

    - Contract revert (e.g. ``NotHarvested`` while the meta vault tree is not harvested):
      logs a warning and returns an empty list. The meta vault's sub vaults reserve
      nothing for it until the call succeeds, but redemption assets of other operators
      are not affected.
    - Other errors (e.g. RPC): raised.
    """
    try:
        return await registry.calculate_sub_vaults_redemptions(
            assets_to_redeem, block_number=block_number
        )
    except ContractLogicError as e:
        reason = None
        if isinstance(e, ContractCustomError) and e.data:
            reason = registry.decode_custom_error(str(e.data))
        logger.warning(
            'Skipping sub vaults redemptions of meta vault %s: '
            'calculateSubVaultsRedemptions reverted with %s',
            meta_vault,
            reason or format_error(e),
        )
        return []


async def _get_meta_vaults_tree(
    vaults: list[ChecksumAddress],
    block_number: BlockNumber | None = None,
) -> tuple[
    dict[ChecksumAddress, SubVaultsRegistryContract],
    dict[ChecksumAddress, list[ChecksumAddress]],
]:
    """Find the meta vaults reachable from ``vaults`` through sub vaults.

    Returns the sub vaults registry and the direct sub vaults of every such meta vault.
    """
    registries: dict[ChecksumAddress, SubVaultsRegistryContract] = {}
    meta_vault_to_sub_vaults: dict[ChecksumAddress, list[ChecksumAddress]] = {}
    seen: set[ChecksumAddress] = set()
    queue: deque[ChecksumAddress] = deque(vaults)

    while queue:
        vault = queue.popleft()
        if vault in seen:
            continue
        seen.add(vault)
        if not await is_meta_vault(vault):
            continue
        sub_vaults_registry_address = await MetaVaultContract(vault).sub_vaults_registry()
        registries[vault] = SubVaultsRegistryContract(sub_vaults_registry_address)
        meta_vault_to_sub_vaults[vault] = await registries[vault].get_sub_vaults(block_number)
        queue.extend(meta_vault_to_sub_vaults[vault])

    return registries, meta_vault_to_sub_vaults


async def get_sub_vaults_redemptions(
    meta_vault_address: ChecksumAddress,
    assets_to_redeem: Wei,
    block_number: BlockNumber | None = None,
) -> list[SubVaultRedemption]:
    """
    Distribute the assets to redeem from the meta vault across its direct
    sub-vaults only. Does not recurse into nested meta vaults.
    """
    meta_vault_contract = MetaVaultContract(meta_vault_address)
    sub_vaults_registry_address = await meta_vault_contract.sub_vaults_registry()
    sub_vaults_registry_contract = SubVaultsRegistryContract(sub_vaults_registry_address)
    return await sub_vaults_registry_contract.calculate_sub_vaults_redemptions(
        assets_to_redeem, block_number=block_number
    )


@memoize
async def is_meta_vault(vault_address: ChecksumAddress) -> bool:
    """
    Checks if the given vault is a meta vault by comparing its vault ID
    with the predefined META_VAULT_IDS.

    Memoization is used to minimize the number of EL calls.
    """
    vault_contract = VaultContract(vault_address)
    vault_id = await vault_contract.vault_id()
    return vault_id in META_VAULT_IDS
