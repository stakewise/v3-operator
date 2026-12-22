from typing import Iterator
from unittest import mock

import pytest

from src.config.settings import settings
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
)
from src.validators.tests.factories import GLAMSTERDAM_EPOCH


@pytest.fixture
def validators_db(fake_settings):
    """Network validators, builder deposits and checkpoints tables."""
    NetworkValidatorCrud().setup()
    BuilderDepositCrud().setup()
    CheckpointCrud().setup()
    yield
    settings.database.unlink(missing_ok=True)


@pytest.fixture
def no_fork_builders() -> Iterator[None]:
    """The network has no list of builders onboarded at the fork."""
    with mock.patch('src.validators.fork_builders._load_fork_builders', return_value=None):
        yield


@pytest.fixture
def glamsterdam_epoch(fake_settings, no_fork_builders) -> Iterator[int]:
    """Schedules Glamsterdam at `GLAMSTERDAM_EPOCH`."""
    with mock.patch.object(settings.network_config, 'GLAMSTERDAM_EPOCH', GLAMSTERDAM_EPOCH):
        yield GLAMSTERDAM_EPOCH
