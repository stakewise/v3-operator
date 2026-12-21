import random

from eth_typing import BlockNumber
from sw_utils import ChainHead
from web3 import Web3
from web3.types import Gwei, Timestamp, WithdrawalData

from src.config.settings import settings


def create_chain_head(
    epoch: int | None = None,
    block_number: int | None = None,
    slot: int | None = None,
    consensus_ts: int | None = None,
) -> ChainHead:
    if epoch is None:
        epoch = random.randint(1, 10000)

    if slot is None:
        slot = epoch * settings.network_config.SLOTS_PER_EPOCH + 1

    if block_number is None:
        block_number = int(slot * 0.9)

    if consensus_ts is None:
        consensus_ts = (
            settings.network_config.GENESIS_TIMESTAMP
            + slot * settings.network_config.SECONDS_PER_SLOT
        )

    return ChainHead(
        epoch=epoch,
        block_number=BlockNumber(block_number),
        slot=slot,
        consensus_ts=Timestamp(consensus_ts),
    )


def create_withdrawal(validator_index: int, amount: int) -> WithdrawalData:
    return WithdrawalData(
        index=0,
        validatorIndex=validator_index,
        address=Web3.to_checksum_address('0x' + '11' * 20),
        amount=Gwei(amount),
    )
