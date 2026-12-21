from typing import Iterator
from unittest import mock

import pytest
from eth_typing import BlockNumber
from sw_utils.tests import faker
from web3 import Web3

from src.config.networks import AVAILABLE_NETWORKS, NETWORKS
from src.validators.builders_onboarding import is_validator_approvals_blocked
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
)
from src.validators.fork_builders import (
    FORK_BUILDERS_DIR,
    ForkBuilders,
    _load_fork_builders,
    apply_fork_builders,
)
from src.validators.tests.factories import (
    GLAMSTERDAM_EPOCH,
    create_deposit_event,
    run_network_validators_processor,
    save_builder_deposit,
    save_network_validator,
)

FIRST_BLOCK = BlockNumber(900)
PRE_FORK_BLOCK = BlockNumber(FIRST_BLOCK - 1)
HEAD_BLOCK = BlockNumber(1000)
BUILDER_KEY = faker.validator_public_key()


@pytest.fixture
def fork_builders(glamsterdam_epoch) -> Iterator[None]:
    with mock.patch(
        'src.validators.fork_builders._load_fork_builders',
        return_value=ForkBuilders(
            fork_epoch=GLAMSTERDAM_EPOCH,
            first_block=FIRST_BLOCK,
            public_keys=frozenset([BUILDER_KEY]),
        ),
    ):
        yield


@pytest.mark.usefixtures('validators_db', 'fork_builders')
class TestScan:
    @pytest.mark.parametrize(
        ('listed', 'prefix', 'block_number', 'is_validator'),
        [
            (True, b'\xb0', PRE_FORK_BLOCK, False),
            (True, b'\xb0', FIRST_BLOCK, True),
            (True, b'\x01', PRE_FORK_BLOCK, True),
            (False, b'\xb0', PRE_FORK_BLOCK, True),
            (False, b'\xb0', FIRST_BLOCK, True),
        ],
    )
    async def test_deposit(self, listed, prefix, block_number, is_validator):
        public_key = BUILDER_KEY if listed else faker.validator_public_key()
        event = create_deposit_event(public_key, prefix, block_number=block_number)

        await run_network_validators_processor([event], HEAD_BLOCK)

        assert NetworkValidatorCrud().is_validator_registered(public_key) is is_validator
        assert not BuilderDepositCrud().has_builder_deposits()


@pytest.mark.usefixtures('validators_db', 'fork_builders')
class TestApplyForkBuilders:
    def test_resolves_database(self):
        regular = save_network_validator(BlockNumber(10))
        # saved by an operator version without Glamsterdam support
        save_network_validator(BlockNumber(11), BUILDER_KEY)
        processed = save_builder_deposit(BlockNumber(12))
        save_builder_deposit(BlockNumber(13), BUILDER_KEY)
        CheckpointCrud().update_network_validators_checkpoint(HEAD_BLOCK)
        assert is_validator_approvals_blocked()

        apply_fork_builders()

        assert NetworkValidatorCrud().get_registered_public_keys(
            [regular, processed, BUILDER_KEY]
        ) == {regular, processed}
        assert not BuilderDepositCrud().has_builder_deposits()
        assert CheckpointCrud().get_network_validators_checkpoint() == PRE_FORK_BLOCK
        assert not is_validator_approvals_blocked()

    async def test_builder_deposited_as_validator_after_fork_is_restored(self):
        save_network_validator(BlockNumber(11), BUILDER_KEY)
        CheckpointCrud().update_network_validators_checkpoint(HEAD_BLOCK)

        apply_fork_builders()
        event = create_deposit_event(BUILDER_KEY, b'\x01', block_number=950)
        await run_network_validators_processor([event], HEAD_BLOCK)

        assert NetworkValidatorCrud().is_validator_registered(BUILDER_KEY)

    @pytest.mark.parametrize('checkpoint', [None, BlockNumber(500)])
    def test_earlier_checkpoint_is_kept(self, checkpoint):
        if checkpoint is not None:
            CheckpointCrud().update_network_validators_checkpoint(checkpoint)

        apply_fork_builders()

        assert CheckpointCrud().get_network_validators_checkpoint() == checkpoint

    def test_runs_once(self):
        apply_fork_builders()
        CheckpointCrud().update_network_validators_checkpoint(HEAD_BLOCK)
        save_network_validator(BlockNumber(950), BUILDER_KEY)

        apply_fork_builders()

        assert NetworkValidatorCrud().is_validator_registered(BUILDER_KEY)
        assert CheckpointCrud().get_network_validators_checkpoint() == HEAD_BLOCK

    def test_rolls_back_on_error(self):
        save_network_validator(BlockNumber(11), BUILDER_KEY)
        save_builder_deposit(BlockNumber(12))

        with (
            mock.patch.object(CheckpointCrud, 'update_checkpoint', side_effect=RuntimeError),
            pytest.raises(RuntimeError),
        ):
            apply_fork_builders()

        assert NetworkValidatorCrud().is_validator_registered(BUILDER_KEY)
        assert BuilderDepositCrud().has_builder_deposits()


@pytest.mark.usefixtures('validators_db', 'glamsterdam_epoch')
def test_no_list_changes_nothing():
    save_builder_deposit(BlockNumber(12))

    apply_fork_builders()

    assert BuilderDepositCrud().has_builder_deposits()
    crud = CheckpointCrud()
    assert crud.get_checkpoint(crud.CHECKPOINT_BUILDERS_ONBOARDING) is None


def test_shipped_lists():
    networks = [path.stem for path in FORK_BUILDERS_DIR.glob('*.json')]
    assert 'hoodi' in networks

    for network in networks:
        assert network in AVAILABLE_NETWORKS
        fork_builders = _load_fork_builders(network)
        assert fork_builders is not None
        assert fork_builders.fork_epoch == NETWORKS[network].GLAMSTERDAM_EPOCH
        for public_key in fork_builders.public_keys:
            # the same format as in the database
            assert public_key == Web3.to_hex(Web3.to_bytes(hexstr=public_key))
            assert len(public_key) == 98
