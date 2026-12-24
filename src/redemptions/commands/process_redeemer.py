import asyncio
import logging
import sys
from dataclasses import replace
from pathlib import Path

import click
from eth_typing import BlockNumber, ChecksumAddress
from sw_utils import InterruptHandler
from web3 import Web3
from web3.types import Gwei, Wei

from src.common.clients import close_clients, execution_client, setup_clients
from src.common.contracts import VaultContract
from src.common.execution import (
    check_gas_price,
    check_wallet_balance,
    get_finalized_block_number,
    wait_for_execution_endpoints_synced,
)
from src.common.logging import LOG_LEVELS, setup_logging
from src.common.startup_check import (
    check_execution_nodes_network,
    wait_for_execution_node,
)
from src.common.utils import error_verbose, format_error, log_verbose
from src.common.wallet import wallet
from src.config.networks import AVAILABLE_NETWORKS, ZERO_CHECKSUM_ADDRESS
from src.config.settings import settings
from src.meta_vault.service import get_sub_vaults_redemptions, is_meta_vault
from src.meta_vault.typings import SubVaultRedemption
from src.redemptions.contracts import os_token_redeemer_contract
from src.redemptions.execution import (
    format_os_token_shares,
    simulate_redeem_position,
    simulate_redeem_sub_vaults_assets,
    tx_process_exit_queue,
    tx_redeem_position,
    tx_redeem_sub_vaults_assets,
    update_vaults_state,
)
from src.redemptions.fetch_positions import (
    cached_fetch_positions_from_ipfs,
    fetch_positions_with_processed_shares,
    update_positions_cache,
    update_processed_shares_cache,
)
from src.redemptions.merkle_tree import PositionsMerkleTree
from src.redemptions.os_token_converter import (
    OsTokenConverter,
    create_os_token_converter,
)
from src.redemptions.tasks import (
    assign_shares_to_redeem_at_block,
    get_vault_os_token_position,
)
from src.redemptions.typings import OsTokenPosition
from src.validators.execution import get_withdrawable_assets

logger = logging.getLogger(__name__)

DEFAULT_INTERVAL = 60  # 1 minute
DEFAULT_MIN_QUEUED_ASSETS = Web3.to_wei(0.1, 'ether')
DEFAULT_MIN_QUEUED_ASSETS_GWEI = Web3.from_wei(DEFAULT_MIN_QUEUED_ASSETS, 'gwei')

# Haircut (0.01%): redemptions are capped at a vault's withdrawable assets minus the haircut.
#
# Why:
# - The osToken rate grows every second, so shares are worth more on tx inclusion than
#   when calculated. Without a margin the vault reverts with InvalidReceivedAssets.
#
# Why 1 bps:
# - Covers ~1.5 days of rate growth at 2-3% APR (~9 hours at 10% APR).
# - Well beyond the duration of a redemption round.
# - The residual is redeemed in later rounds.
WITHDRAWABLE_ASSETS_HAIRCUT_BPS = 1

# Minimum assets to redeem when a position is capped to a vault's withdrawable assets.
#
# Why:
# - The haircut leaves a residual, so each later round redeems 1 bps of the previous one
#   until the vault gets new liquidity.
# - Such dust redemptions cost more gas than they are worth.
# - Uncapped redemptions are not affected: they redeem the assigned shares in full.
MIN_CAPPED_REDEEM_ASSETS = Web3.to_wei(0.001, 'ether')


@click.option(
    '--wallet-password-file',
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    envvar='WALLET_PASSWORD_FILE',
    help='Absolute path to the wallet password file. '
    'Default is the file generated with "create-wallet" command.',
)
@click.option(
    '--wallet-file',
    type=click.Path(exists=True, file_okay=True, dir_okay=False),
    envvar='WALLET_FILE',
    help='Absolute path to the wallet. '
    'Default is the file generated with "create-wallet" command.',
)
@click.option(
    '--execution-endpoints',
    type=str,
    envvar='EXECUTION_ENDPOINTS',
    prompt='Enter the comma separated list of API endpoints for execution nodes',
    help='Comma separated list of API endpoints for execution nodes.',
)
@click.option(
    '--execution-jwt-secret',
    type=str,
    envvar='EXECUTION_JWT_SECRET',
    help='JWT secret key used for signing and verifying JSON Web Tokens'
    ' when connecting to execution nodes.',
)
@click.option(
    '--interval',
    type=int,
    default=DEFAULT_INTERVAL,
    envvar='INTERVAL',
    help='Sleep interval in seconds between processing rounds.',
)
@click.option(
    '--min-queued-assets-gwei',
    type=int,
    default=DEFAULT_MIN_QUEUED_ASSETS_GWEI,
    envvar='MIN_QUEUED_ASSETS_GWEI',
    help='Minimum queued assets (in Gwei) to trigger redemption processing.',
)
@click.option(
    '--log-level',
    type=click.Choice(
        LOG_LEVELS,
        case_sensitive=False,
    ),
    default='INFO',
    envvar='LOG_LEVEL',
    help='The log level.',
)
@click.option(
    '-v',
    '--verbose',
    help='Enable debug mode. Default is false.',
    envvar='VERBOSE',
    is_flag=True,
)
@click.option(
    '--dry-run',
    help='Simulate redeemOsTokenPositions calls without submitting transactions. '
    'Default is false.',
    envvar='DRY_RUN',
    is_flag=True,
)
@click.option(
    '--network',
    help='The network of the meta vaults.',
    prompt='Enter the network name',
    envvar='NETWORK',
    type=click.Choice(
        AVAILABLE_NETWORKS,
        case_sensitive=False,
    ),
)
@click.command(help='Processes redemptions and exit queue checkpoints.')
# pylint: disable-next=too-many-arguments
def process_redeemer(
    execution_endpoints: str,
    execution_jwt_secret: str | None,
    network: str,
    verbose: bool,
    dry_run: bool,
    log_level: str,
    interval: int,
    min_queued_assets_gwei: int,
    wallet_file: str | None,
    wallet_password_file: str | None,
) -> None:
    settings.set(
        # No specific vault address is set — redemptions are processed across all vaults.
        vault=ZERO_CHECKSUM_ADDRESS,
        vault_dir=Path.home() / '.stakewise',
        execution_endpoints=execution_endpoints,
        execution_jwt_secret=execution_jwt_secret,
        verbose=verbose,
        network=network,
        wallet_file=wallet_file,
        wallet_password_file=wallet_password_file,
        log_level=log_level,
    )
    try:
        asyncio.run(
            main(
                interval=interval,
                min_queued_assets=Gwei(min_queued_assets_gwei),
                dry_run=dry_run,
            )
        )
    except Exception as e:
        log_verbose(e)
        sys.exit(1)


async def main(
    interval: int,
    min_queued_assets: Gwei,
    dry_run: bool = False,
) -> None:
    setup_logging()
    await setup_clients()
    await _startup_check()
    if dry_run:
        logger.info('Dry run enabled: redeemOsTokenPositions calls will be simulated only.')
    try:
        with InterruptHandler() as interrupt_handler:
            while not interrupt_handler.exit:
                await process(
                    min_queued_assets=min_queued_assets,
                    dry_run=dry_run,
                )
                await interrupt_handler.sleep(interval)

    finally:
        await close_clients()


async def process(
    min_queued_assets: Gwei,
    dry_run: bool = False,
) -> None:
    try:
        await _redeem_os_token_positions(min_queued_assets=min_queued_assets, dry_run=dry_run)
    finally:
        if dry_run:
            logger.info('Dry run: skipping processExitQueue.')
        else:
            # Re-fetch block number after redemption processing
            # to ensure we read the latest on-chain state.
            block_number = await execution_client.eth.block_number
            if await os_token_redeemer_contract.can_process_exit_queue(block_number):
                logger.info('Exit queue can be processed. Calling processExitQueue...')
                await tx_process_exit_queue()


async def _redeem_os_token_positions(
    min_queued_assets: Gwei,
    dry_run: bool = False,
) -> None:
    """Perform the OsToken redemption flow for a single iteration.

    Returns early when there is nothing to redeem; the caller still processes
    the exit queue regardless.
    """
    if not await check_gas_price():
        return

    block_number = await execution_client.eth.block_number

    queued_shares = await os_token_redeemer_contract.queued_shares(block_number)
    os_token_converter = await create_os_token_converter(block_number)
    queued_assets = os_token_converter.to_assets(queued_shares)
    if queued_assets < Web3.to_wei(min_queued_assets, 'gwei'):
        logger.info(
            'Queued assets %(queued)s %(symbol)s below threshold %(threshold)s %(symbol)s. '
            'Skipping to next interval.',
            {
                'queued': Web3.from_wei(queued_assets, 'ether'),
                'threshold': Web3.from_wei(Web3.to_wei(min_queued_assets, 'gwei'), 'ether'),
                'symbol': settings.network_config.VAULT_BALANCE_SYMBOL,
            },
        )
        return

    nonce = await os_token_redeemer_contract.nonce(block_number)
    if nonce == 0:
        logger.info('Zero nonce for redemption. Skipping to next interval.')
        return

    logger.info(
        'Process queued shares for redemption: %(shares)s (%(os_token)s)',
        {
            'shares': queued_shares,
            'os_token': format_os_token_shares(queued_shares),
        },
    )

    # Update both caches at the finalized block
    finalized_block_number = await get_finalized_block_number()
    await update_positions_cache(finalized_block_number)
    await update_processed_shares_cache(finalized_block_number)

    # Fetch ALL positions from IPFS so the merkle tree matches the on-chain root.
    all_positions = await cached_fetch_positions_from_ipfs(nonce, block_number)
    if not all_positions:
        logger.info('No positions found. Skipping to next interval.')
        return

    logger.info('Fetching positions and processed shares')
    positions_with_processed_shares = await fetch_positions_with_processed_shares(
        nonce=nonce, block_number=block_number
    )
    logger.info('Assigning shares to redeem')
    # Assign every position in full: redeem_positions spends the queued shares only on
    # positions whose vaults can pay, so an illiquid vault early in the list does not
    # block the liquid ones after it. Vault state is updated lazily inside it.
    os_token_positions = await assign_shares_to_redeem_at_block(
        positions_with_processed_shares,
        total_redemption_shares=Wei(
            sum(position.unprocessed_shares for position in positions_with_processed_shares)
        ),
        block_number=block_number,
    )
    if not os_token_positions:
        logger.info('No redeemable positions found. Skipping to next interval.')
        return

    # Leaves use `nonce - 1`: setting the positions root increments the
    # on-chain nonce, leaving it one ahead of the nonce baked into the leaves.
    tree = PositionsMerkleTree(all_positions, leaf_nonce=nonce - 1)
    await redeem_positions(
        tree=tree,
        os_token_positions=os_token_positions,
        queued_shares=queued_shares,
        converter=os_token_converter,
        block_number=block_number,
        dry_run=dry_run,
    )


# pylint: disable-next=too-many-arguments,too-many-branches,too-many-locals
async def redeem_positions(
    tree: PositionsMerkleTree,
    os_token_positions: list[OsTokenPosition],
    queued_shares: Wei,
    converter: OsTokenConverter,
    block_number: BlockNumber,
    dry_run: bool = False,
) -> None:
    """Redeem positions one by one in list order until ``queued_shares`` are redeemed.
    Only redeemed shares count towards ``queued_shares``: a skipped or capped position
    leaves its share of the queue to the next ones. Skips and caps are applied on top of
    the shares_to_redeem already assigned by assign_shares_to_redeem_at_block:

    - Unless ``dry_run``, a vault is updated on-chain the first time the loop reaches it,
      so only vaults reached while the queue lasts are harvested. A vault whose update
      fails is skipped below if it still requires a state update.
    - Positions on a vault already marked unharvested this round are skipped.
    - A live position with LTV > 1 is skipped.
    - shares_to_redeem is capped by the owner's live minted shares.
    - A vault requiring a state update is marked unharvested and its positions skipped.
    - A meta vault short on withdrawable assets first redeems assets from its sub vaults
      (skipped in dry-run mode).
    - shares_to_redeem is capped by the vault's remaining withdrawable assets, minus
      a small haircut (see WITHDRAWABLE_ASSETS_HAIRCUT_BPS).
    - A capped position below MIN_CAPPED_REDEEM_ASSETS is skipped.
    - A position that fails to simulate or submit is skipped; the rest continue.
    """
    unharvested_vaults: set[ChecksumAddress] = set()
    updated_vaults: set[ChecksumAddress] = set()
    remaining_shares = queued_shares

    for position in os_token_positions:
        if remaining_shares <= 0:
            break

        logger.info('Processing position index=%d', position.index)
        shares_to_redeem = Wei(min(position.shares_to_redeem, remaining_shares))

        if position.vault in unharvested_vaults:
            continue

        if not dry_run and position.vault not in updated_vaults:
            updated_vaults.add(position.vault)
            # The result is ignored: a failed update leaves the vault as it was. If it still
            # requires a state update, the check below skips it; otherwise it is redeemed on
            # its last harvested state, which the contracts accept.
            try:
                await update_vaults_state([position.vault])
            except Exception as e:  # pylint: disable=broad-except
                error_verbose('Failed to update vault %s: %s', position.vault, format_error(e))
            # Block number and converter are re-read so the reads below see the fresh state.
            block_number = await execution_client.eth.block_number
            converter = await create_os_token_converter(block_number)

        vault_os_token_position = await get_vault_os_token_position(
            position, converter, block_number
        )
        if vault_os_token_position.ltv > 1:
            logger.info('Skipping position index=%d: LTV > 1', position.index)
            continue

        # Cap by the live minted position: the owner may have repaid or been
        # liquidated after the positions file was published.
        shares_to_redeem = Wei(min(shares_to_redeem, vault_os_token_position.minted_shares))
        if shares_to_redeem <= 0:
            logger.info(
                'Skipping position index=%d: owner has no live osToken position', position.index
            )
            continue
        assets_to_redeem = converter.to_assets(shares_to_redeem)

        if await VaultContract(position.vault).is_state_update_required(block_number):
            logger.info('Skipping unharvested vault %s', position.vault)
            unharvested_vaults.add(position.vault)
            continue

        # Read at the latest block, so that earlier redemptions in this round and
        # sub vault redemptions of meta vaults are reflected. Both transactions wait
        # for the execution endpoints to sync to the receipt block.
        withdrawable = await get_withdrawable_assets(position.vault)

        max_assets_to_redeem = _apply_withdrawable_haircut(withdrawable)
        if assets_to_redeem > max_assets_to_redeem and await is_meta_vault(position.vault):
            if await _redeem_meta_vault_sub_vaults(
                meta_vault=position.vault,
                assets_to_redeem=assets_to_redeem,
                dry_run=dry_run,
            ):
                withdrawable = await get_withdrawable_assets(position.vault)
                max_assets_to_redeem = _apply_withdrawable_haircut(withdrawable)

        if assets_to_redeem > max_assets_to_redeem:
            assets_to_redeem = max_assets_to_redeem
            if assets_to_redeem < MIN_CAPPED_REDEEM_ASSETS:
                logger.info(
                    'Skipping position index=%d: vault %s withdrawable assets are too low',
                    position.index,
                    position.vault,
                )
                continue
            shares_to_redeem = converter.to_shares(assets_to_redeem)

        position_to_redeem = replace(position, shares_to_redeem=shares_to_redeem)

        # Always simulate first to catch reverts before broadcasting a real tx.
        if not await simulate_redeem_position(position=position_to_redeem, tree=tree):
            continue

        # In dry-run mode we stop at simulation; otherwise submit the real tx.
        if not dry_run and not await tx_redeem_position(position=position_to_redeem, tree=tree):
            continue

        remaining_shares = Wei(remaining_shares - shares_to_redeem)


async def _redeem_meta_vault_sub_vaults(
    meta_vault: ChecksumAddress,
    assets_to_redeem: Wei,
    dry_run: bool,
) -> bool:
    """Redeem assets from the meta vault's sub vaults so it can cover ``assets_to_redeem``.

    Nested meta vaults are redeemed bottom-up, so their withdrawable assets are
    topped up before the parent meta vault redeems from them. Each transaction is
    simulated first and skipped when it would redeem nothing, e.g. while the sub
    vaults have no withdrawable assets. Stops at the first failed simulation or
    transaction.

    Returns ``True`` when at least one transaction succeeded; execution endpoints
    are then synced to its receipt block.
    """
    if dry_run:
        logger.info('Dry run: skipping redeemSubVaultsAssets for meta vault %s', meta_vault)
        return False

    try:
        redeem_order = await _build_meta_vault_redeem_order(meta_vault, assets_to_redeem)
    except Exception as e:  # pylint: disable=broad-except
        error_verbose(
            'Failed to build sub vaults redeem order for meta vault %s: %s',
            meta_vault,
            format_error(e),
        )
        return False

    last_receipt_block: BlockNumber | None = None
    for redemption in redeem_order:
        redeemed_assets = await simulate_redeem_sub_vaults_assets(
            redemption.vault, redemption.assets
        )
        if redeemed_assets is None:
            break
        if redeemed_assets == 0:
            logger.info(
                'Skipping redeemSubVaultsAssets for meta vault %s: nothing to redeem',
                redemption.vault,
            )
            continue
        receipt_block = await tx_redeem_sub_vaults_assets(redemption.vault, redemption.assets)
        if receipt_block is None:
            break
        last_receipt_block = receipt_block

    if last_receipt_block is None:
        return False

    # Barrier against fallback endpoints lagging behind the receipt block.
    await wait_for_execution_endpoints_synced(last_receipt_block)
    return True


async def _build_meta_vault_redeem_order(
    meta_vault: ChecksumAddress,
    assets_to_redeem: Wei,
) -> list[SubVaultRedemption]:
    """Build bottom-up order of sub vaults redemptions for nested meta vaults.

    For meta vault A with sub vault B (also a meta vault) with sub vaults C, D:
    returns [(B, assets_B), (A, assets_A)] so B is redeemed first.
    """
    order: list[SubVaultRedemption] = []
    for redemption in await get_sub_vaults_redemptions(meta_vault, assets_to_redeem):
        if redemption.assets > 0 and await is_meta_vault(redemption.vault):
            order.extend(await _build_meta_vault_redeem_order(redemption.vault, redemption.assets))

    order.append(SubVaultRedemption(vault=meta_vault, assets=assets_to_redeem))
    return order


def _apply_withdrawable_haircut(withdrawable: Wei) -> Wei:
    """Maximum assets to redeem from a vault with ``withdrawable`` assets."""
    return Wei(withdrawable * (10_000 - WITHDRAWABLE_ASSETS_HAIRCUT_BPS) // 10_000)


async def _startup_check() -> None:
    logger.info('Checking connection to execution nodes...')
    await wait_for_execution_node()

    logger.info('Checking execution nodes network...')
    await check_execution_nodes_network()

    logger.info('Checking Position Manager role...')
    positions_manager = await os_token_redeemer_contract.positions_manager()
    if positions_manager != wallet.account.address:
        raise RuntimeError(
            f'The Position Manager role must be assigned to the address {wallet.account.address}.'
        )

    logger.info('Checking wallet balance %s...', wallet.address)
    await check_wallet_balance()
