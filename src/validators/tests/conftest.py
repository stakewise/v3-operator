from typing import Iterator
from unittest import mock

import pytest

from src.config.networks import HOODI, NETWORKS
from src.config.settings import settings
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
    VaultValidatorCrud,
)
from src.validators.tests.factories import FORK_EPOCH


@pytest.fixture
def network_validator_crud(fake_settings):
    crud = NetworkValidatorCrud()
    crud.setup()
    yield crud
    settings.database.unlink(missing_ok=True)


@pytest.fixture
def checkpoint_crud(fake_settings):
    crud = CheckpointCrud()
    crud.setup()
    yield crud
    settings.database.unlink(missing_ok=True)


@pytest.fixture
def checkpoint_crud_no_setup(fake_settings):
    yield CheckpointCrud()
    settings.database.unlink(missing_ok=True)


@pytest.fixture
def builder_deposit_crud(fake_settings):
    crud = BuilderDepositCrud()
    crud.setup()
    yield crud
    settings.database.unlink(missing_ok=True)


@pytest.fixture
def validators_db(network_validator_crud, checkpoint_crud, builder_deposit_crud) -> None:
    """Network validators, builder deposits and checkpoints tables."""


@pytest.fixture
def vault_validator_crud(fake_settings):
    crud = VaultValidatorCrud()
    crud.setup()
    yield crud
    settings.database.unlink(missing_ok=True)


@pytest.fixture
def compounding_creds(fake_settings) -> str:
    return '0x02' + '00' * 11 + settings.vault[2:].lower()


@pytest.fixture
def no_fork_builders() -> Iterator[None]:
    """The network has no list of builders onboarded at the fork."""
    with mock.patch('src.validators.fork_builders._load_fork_builders', return_value=None):
        yield


@pytest.fixture
def fork_epoch(fake_settings, no_fork_builders) -> Iterator[int]:
    """Schedules Glamsterdam at `FORK_EPOCH`."""
    with mock.patch.object(NETWORKS[HOODI], 'GLAMSTERDAM_EPOCH', FORK_EPOCH):
        yield FORK_EPOCH
