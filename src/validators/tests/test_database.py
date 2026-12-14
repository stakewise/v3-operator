import pytest
from eth_typing import BlockNumber
from sw_utils.tests import faker

from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
    save_network_validators_with_checkpoint,
    transaction,
)
from src.validators.typings import BuilderDeposit, NetworkValidator

pytestmark = pytest.mark.usefixtures('validators_db')


class TestCheckpointCrud:
    def test_missing(self):
        assert CheckpointCrud().get_network_validators_checkpoint() is None

    def test_never_lowers(self):
        crud = CheckpointCrud()
        crud.update_network_validators_checkpoint(BlockNumber(100))
        crud.update_network_validators_checkpoint(BlockNumber(50))
        assert crud.get_network_validators_checkpoint() == 100

        crud.update_network_validators_checkpoint(BlockNumber(150))
        assert crud.get_network_validators_checkpoint() == 150

    def test_setup_is_idempotent(self):
        crud = CheckpointCrud()
        crud.update_network_validators_checkpoint(BlockNumber(100))
        crud.setup()
        assert crud.get_network_validators_checkpoint() == 100


class TestBuilderDepositCrud:
    def test_keeps_first_deposit_block(self):
        public_key = faker.validator_public_key()
        crud = BuilderDepositCrud()
        assert not crud.has_builder_deposits()

        crud.save_builder_deposits([BuilderDeposit(public_key, BlockNumber(10))])
        crud.save_builder_deposits([BuilderDeposit(public_key, BlockNumber(20))])

        assert crud.has_builder_deposits()
        assert crud.get_builder_deposits() == [BuilderDeposit(public_key, BlockNumber(10))]

        crud.delete_all_builder_deposits()
        assert not crud.has_builder_deposits()


class TestNetworkValidatorCrud:
    def test_registered_and_delete(self):
        registered = faker.validator_public_key()
        other = faker.validator_public_key()
        crud = NetworkValidatorCrud()
        crud.save_network_validators([NetworkValidator(registered, BlockNumber(1))])

        assert crud.get_registered_public_keys([registered, other]) == {registered}
        assert crud.get_registered_public_keys([]) == set()

        crud.delete_network_validators([registered])
        assert crud.get_registered_public_keys([registered]) == set()


def test_save_network_validators_with_checkpoint():
    validator = NetworkValidator(faker.validator_public_key(), BlockNumber(5))
    builder_deposit = BuilderDeposit(faker.validator_public_key(), BlockNumber(6))

    save_network_validators_with_checkpoint([validator], BlockNumber(10), [builder_deposit])

    assert NetworkValidatorCrud().is_validator_registered(validator.public_key)
    assert BuilderDepositCrud().get_builder_deposits() == [builder_deposit]
    assert CheckpointCrud().get_network_validators_checkpoint() == 10


def test_transaction_rolls_back_on_error():
    public_key = faker.validator_public_key()
    with pytest.raises(RuntimeError):
        with transaction() as connection:
            NetworkValidatorCrud(connection).save_network_validators(
                [NetworkValidator(public_key, BlockNumber(1))]
            )
            CheckpointCrud(connection).update_network_validators_checkpoint(BlockNumber(10))
            raise RuntimeError('boom')

    assert not NetworkValidatorCrud().is_validator_registered(public_key)
    assert CheckpointCrud().get_network_validators_checkpoint() is None
