import asyncio
import logging
import time

from eth_typing import BlockNumber
from sw_utils import ExecutionBehindConsensusError, GasManager, InterruptHandler
from sw_utils import (
    get_payload_expected_withdrawals as sw_get_payload_expected_withdrawals,
)
from sw_utils.typings import ChainHead
from web3 import Web3
from web3.types import Wei, WithdrawalData

from src.common.clients import execution_client
from src.common.consensus import EXECUTION_HEAD_SYNC_POLL_INTERVAL
from src.common.metrics import metrics
from src.common.tasks import BaseTask
from src.common.wallet import wallet
from src.config.settings import settings

logger = logging.getLogger(__name__)

EXECUTION_ENDPOINT_SYNC_POLL_INTERVAL = 0.1


class WalletTask(BaseTask):
    async def process_block(self, interrupt_handler: InterruptHandler) -> None:
        await check_wallet_balance()


async def check_wallet_balance() -> None:
    wallet_min_balance = settings.network_config.WALLET_MIN_BALANCE
    symbol = settings.network_config.WALLET_BALANCE_SYMBOL

    if wallet_min_balance <= 0:
        return

    wallet_balance = await get_wallet_balance()

    metrics.wallet_balance.labels(network=settings.network).set(wallet_balance)

    if wallet_balance < wallet_min_balance:
        logger.warning(
            'Wallet %s balance is too low. At least %s %s is recommended.',
            wallet.address,
            Web3.from_wei(wallet_min_balance, 'ether'),
            symbol,
        )


async def get_wallet_balance() -> Wei:
    return await execution_client.eth.get_balance(wallet.address)


async def check_gas_price(high_priority: bool = False) -> bool:
    gas_manager = build_gas_manager()
    return await gas_manager.check_gas_price(high_priority)


async def wait_for_payload_expected_withdrawals(
    chain_head: ChainHead,
) -> list[WithdrawalData] | None:
    """
    Withdrawals deducted from CL balances at `chain_head.slot` that reach the EL
    only in block `chain_head.block_number + 1`. Always empty before Glamsterdam.

    For the latest head, block N+1 is the payload of the head slot and is revealed
    later in the same slot, so wait for it for up to one slot. Returns None if it is
    still missing: the payload was not revealed (or the EL lags), and the same
    withdrawals reach the EL in a later block.
    """
    deadline = time.monotonic() + settings.network_config.SECONDS_PER_BLOCK
    while True:
        try:
            return await sw_get_payload_expected_withdrawals(
                execution_client=execution_client,
                chain_head=chain_head,
                network_config=settings.network_config,
            )
        except ExecutionBehindConsensusError:
            if time.monotonic() >= deadline:
                return None
            await asyncio.sleep(EXECUTION_HEAD_SYNC_POLL_INTERVAL)


async def wait_for_execution_endpoints_synced(target_block: BlockNumber) -> None:
    while True:
        current_block = await execution_client.eth.block_number
        if current_block >= target_block:
            return
        await asyncio.sleep(EXECUTION_ENDPOINT_SYNC_POLL_INTERVAL)


async def get_finalized_block_number() -> BlockNumber:
    finalized_block = await execution_client.eth.get_block('finalized')
    return BlockNumber(finalized_block['number'])


def build_gas_manager() -> GasManager:
    min_effective_priority_fee_per_gas = settings.network_config.MIN_EFFECTIVE_PRIORITY_FEE_PER_GAS
    return GasManager(
        execution_client=execution_client,
        max_fee_per_gas=Web3.to_wei(settings.max_fee_per_gas_gwei, 'gwei'),
        priority_fee_num_blocks=settings.priority_fee_num_blocks,
        priority_fee_percentile=settings.priority_fee_percentile,
        min_effective_priority_fee_per_gas=min_effective_priority_fee_per_gas,
    )


def fake_exponential(factor: int, numerator: int, denominator: int) -> int:
    i = 1
    output = 0
    numerator_accum = factor * denominator
    while numerator_accum > 0:
        output += numerator_accum
        numerator_accum = (numerator_accum * numerator) // (denominator * i)
        i += 1
    return output // denominator
