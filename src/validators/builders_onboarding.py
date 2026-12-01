"""
Builders onboarding at the Glamsterdam fork.

A 0xB0 deposit still pending at the fork becomes a builder, not a validator
(`onboard_builders_from_pending_deposits` in the Gloas fork spec),
so until the fork the next validator index is unknown.
Before the fork 0xB0 deposits are saved as builder deposits and approvals are blocked.
"""

from src.common.utils import calc_slot_by_block_timestamp, get_current_timestamp
from src.config.settings import settings
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
)
from src.validators.event_processors import get_latest_deposits
from src.validators.exceptions import ValidatorIndexUnknownError

BUILDER_DEPOSITS_FILTER_APPLIED = 1


def mark_fresh_network_validators() -> None:
    """
    Sets the builder deposits filter marker if the network validators table is empty.
    Call it before the network validators are loaded or scanned.
    """
    checkpoint_crud = CheckpointCrud()
    if (
        checkpoint_crud.get_checkpoint(checkpoint_crud.CHECKPOINT_BUILDER_DEPOSITS_FILTER)
        is not None
        or NetworkValidatorCrud().get_last_network_validator() is not None
    ):
        return
    checkpoint_crud.update_checkpoint(
        checkpoint_crud.CHECKPOINT_BUILDER_DEPOSITS_FILTER, BUILDER_DEPOSITS_FILTER_APPLIED
    )


async def get_validators_start_index() -> int:
    """
    Raises `ValidatorIndexUnknownError` while the index is unknown:
    approvals are blocked, or there are builder deposits not yet saved by the scanner.
    """
    latest_public_keys, latest_builder_deposits = await get_latest_deposits()
    if latest_builder_deposits or is_validator_approvals_blocked():
        raise ValidatorIndexUnknownError()
    return NetworkValidatorCrud().get_next_validator_index(list(latest_public_keys))


def is_validator_approvals_blocked() -> bool:
    """
    Blocked from the first builder deposit until the fork is resolved,
    and after the fork until it is resolved.
    Builder deposits not yet saved by the scanner are not taken into account.
    """
    if BuilderDepositCrud().has_builder_deposits():
        return True

    current_slot = calc_slot_by_block_timestamp(get_current_timestamp())
    if current_slot < settings.network_config.GLAMSTERDAM_SLOT:
        return False

    checkpoint_crud = CheckpointCrud()
    return checkpoint_crud.get_checkpoint(checkpoint_crud.CHECKPOINT_BUILDERS_ONBOARDING) is None
