from typing import Iterator
from unittest import mock

import pytest

from src.config.networks import HOODI, NETWORKS
from src.config.settings import settings
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
)

FORK_EPOCH = 100
FORK_SLOT = FORK_EPOCH * 32


@pytest.fixture
def validators_db(fake_settings):
    """Network validators, builder deposits and checkpoints tables."""
    NetworkValidatorCrud().setup()
    BuilderDepositCrud().setup()
    CheckpointCrud().setup()
    yield
    settings.database.unlink(missing_ok=True)


@pytest.fixture
def fork_epoch(fake_settings) -> Iterator[int]:
    """Schedules Glamsterdam at `FORK_EPOCH`."""
    with mock.patch.object(NETWORKS[HOODI], 'GLAMSTERDAM_EPOCH', FORK_EPOCH):
        yield FORK_EPOCH
