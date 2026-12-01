import sqlite3

import pytest
from eth_typing import BlockNumber
from sw_utils.tests import faker

from src.config.settings import settings
from src.validators.database import (
    CheckpointCrud,
    NetworkValidatorCrud,
    save_network_validators_with_checkpoint,
    transaction,
)
from src.validators.typings import BuilderDeposit, NetworkValidator, VaultValidator


class TestNetworkValidatorCrud:
    def test_setup_creates_table(self, network_validator_crud):
        # Should not raise on second call
        network_validator_crud.setup()

    def test_save_and_get_last(self, network_validator_crud):
        pk1 = faker.validator_public_key()
        pk2 = faker.validator_public_key()
        pk3 = faker.validator_public_key()
        validators = [
            NetworkValidator(public_key=pk1, block_number=BlockNumber(10)),
            NetworkValidator(public_key=pk2, block_number=BlockNumber(20)),
            NetworkValidator(public_key=pk3, block_number=BlockNumber(15)),
        ]
        network_validator_crud.save_network_validators(validators)

        last = network_validator_crud.get_last_network_validator()
        assert last is not None
        assert last.public_key == pk2
        assert last.block_number == BlockNumber(20)

    def test_get_last_empty(self, network_validator_crud):
        result = network_validator_crud.get_last_network_validator()
        assert result is None

    def test_is_validator_registered(self, network_validator_crud):
        pk = faker.validator_public_key()
        validators = [NetworkValidator(public_key=pk, block_number=BlockNumber(1))]
        network_validator_crud.save_network_validators(validators)

        assert network_validator_crud.is_validator_registered(pk)
        other_pk = faker.validator_public_key()
        assert not network_validator_crud.is_validator_registered(other_pk)

    def test_save_duplicate_ignored(self, network_validator_crud):
        pk = faker.validator_public_key()
        validators = [NetworkValidator(public_key=pk, block_number=BlockNumber(1))]
        network_validator_crud.save_network_validators(validators)
        # Should not raise on duplicate insert
        network_validator_crud.save_network_validators(validators)

        assert network_validator_crud.is_validator_registered(pk)

    def test_next_index_empty_table(self, network_validator_crud):
        index = network_validator_crud.get_next_validator_index([])
        assert index == 0

    def test_next_index_with_existing(self, network_validator_crud):
        pk1 = faker.validator_public_key()
        pk2 = faker.validator_public_key()
        pk3 = faker.validator_public_key()
        validators = [
            NetworkValidator(public_key=pk1, block_number=BlockNumber(1)),
            NetworkValidator(public_key=pk2, block_number=BlockNumber(2)),
            NetworkValidator(public_key=pk3, block_number=BlockNumber(3)),
        ]
        network_validator_crud.save_network_validators(validators)

        # No latest keys - count all existing (3) + 0
        index = network_validator_crud.get_next_validator_index([])
        assert index == 3

    def test_next_index_with_latest_keys(self, network_validator_crud):
        pk1 = faker.validator_public_key()
        pk2 = faker.validator_public_key()
        pk3 = faker.validator_public_key()
        validators = [
            NetworkValidator(public_key=pk1, block_number=BlockNumber(1)),
            NetworkValidator(public_key=pk2, block_number=BlockNumber(2)),
            NetworkValidator(public_key=pk3, block_number=BlockNumber(3)),
        ]
        network_validator_crud.save_network_validators(validators)

        # Exclude pk2, pk3: count=1 (pk1) + 2 latest
        idx = network_validator_crud.get_next_validator_index([pk2, pk3])
        assert idx == 3

    def test_next_index_exclude_all(self, network_validator_crud):
        pk1 = faker.validator_public_key()
        pk2 = faker.validator_public_key()
        validators = [
            NetworkValidator(public_key=pk1, block_number=BlockNumber(1)),
            NetworkValidator(public_key=pk2, block_number=BlockNumber(2)),
        ]
        network_validator_crud.save_network_validators(validators)

        # Exclude all: count=0 + 2 latest
        idx = network_validator_crud.get_next_validator_index([pk1, pk2])
        assert idx == 2

    def test_next_index_with_unknown_latest_keys(self, network_validator_crud):
        pk1 = faker.validator_public_key()
        validators = [
            NetworkValidator(public_key=pk1, block_number=BlockNumber(1)),
        ]
        network_validator_crud.save_network_validators(validators)

        unknown_pk = faker.validator_public_key()
        # unknown_pk is not in DB, so NOT IN excludes nothing -> count=1
        # index = count(1) + len(latest_public_keys)(1) = 2
        idx = network_validator_crud.get_next_validator_index([unknown_pk])
        assert idx == 2

    def test_table_name_uses_network(self, network_validator_crud):
        expected = f'{settings.network}_network_validators'
        assert network_validator_crud.NETWORK_VALIDATORS_TABLE == expected


class TestNetworkValidatorCrudBuilders:
    def test_get_registered_public_keys(self, network_validator_crud):
        registered = faker.validator_public_key()
        other = faker.validator_public_key()
        network_validator_crud.save_network_validators(
            [NetworkValidator(public_key=registered, block_number=BlockNumber(1))]
        )

        assert network_validator_crud.get_registered_public_keys([registered, other]) == {
            registered
        }
        assert network_validator_crud.get_registered_public_keys([]) == set()

    def test_delete_network_validators(self, network_validator_crud):
        removed = faker.validator_public_key()
        kept = faker.validator_public_key()
        network_validator_crud.save_network_validators(
            [
                NetworkValidator(public_key=removed, block_number=BlockNumber(1)),
                NetworkValidator(public_key=kept, block_number=BlockNumber(2)),
            ]
        )

        network_validator_crud.delete_network_validators([removed])
        network_validator_crud.delete_network_validators([])

        assert network_validator_crud.get_registered_public_keys([removed, kept]) == {kept}

    def test_delete_all_network_validators(self, network_validator_crud):
        network_validator_crud.save_network_validators(
            [NetworkValidator(public_key=faker.validator_public_key(), block_number=BlockNumber(1))]
        )

        network_validator_crud.delete_all_network_validators()

        assert network_validator_crud.get_last_network_validator() is None


class TestBuilderDepositCrud:
    def test_save_and_get_ordered_by_block(self, builder_deposit_crud):
        late = BuilderDeposit(public_key=faker.validator_public_key(), block_number=BlockNumber(20))
        early = BuilderDeposit(
            public_key=faker.validator_public_key(), block_number=BlockNumber(10)
        )

        builder_deposit_crud.save_builder_deposits([late, early])

        assert builder_deposit_crud.get_builder_deposits() == [early, late]

    def test_keeps_first_deposit_block(self, builder_deposit_crud):
        public_key = faker.validator_public_key()
        first = BuilderDeposit(public_key=public_key, block_number=BlockNumber(10))
        second = BuilderDeposit(public_key=public_key, block_number=BlockNumber(20))

        builder_deposit_crud.save_builder_deposits([first])
        builder_deposit_crud.save_builder_deposits([second])

        assert builder_deposit_crud.get_builder_deposits() == [first]

    def test_delete_all(self, builder_deposit_crud):
        builder_deposit_crud.save_builder_deposits(
            [BuilderDeposit(public_key=faker.validator_public_key(), block_number=BlockNumber(1))]
        )

        builder_deposit_crud.delete_all_builder_deposits()

        assert builder_deposit_crud.get_builder_deposits() == []


class TestSaveNetworkValidatorsWithCheckpoint:
    def test_saves_validators_builder_deposits_and_checkpoint(
        self, network_validator_crud, builder_deposit_crud, checkpoint_crud
    ):
        validator = NetworkValidator(
            public_key=faker.validator_public_key(), block_number=BlockNumber(5)
        )
        deposit = BuilderDeposit(
            public_key=faker.validator_public_key(), block_number=BlockNumber(6)
        )

        save_network_validators_with_checkpoint([validator], BlockNumber(10), [deposit])

        assert network_validator_crud.is_validator_registered(validator.public_key)
        assert builder_deposit_crud.get_builder_deposits() == [deposit]
        assert checkpoint_crud.get_network_validators_checkpoint() == BlockNumber(10)

    def test_rolls_back_everything_on_error(
        self, network_validator_crud, builder_deposit_crud, checkpoint_crud
    ):
        validator = NetworkValidator(
            public_key=faker.validator_public_key(), block_number=BlockNumber(5)
        )
        invalid_deposit = BuilderDeposit(
            public_key=faker.validator_public_key(), block_number=None  # type: ignore[arg-type]
        )

        with pytest.raises(sqlite3.IntegrityError):
            save_network_validators_with_checkpoint([validator], BlockNumber(10), [invalid_deposit])

        assert not network_validator_crud.is_validator_registered(validator.public_key)
        assert builder_deposit_crud.get_builder_deposits() == []
        assert checkpoint_crud.get_network_validators_checkpoint() is None


class TestTransaction:
    @pytest.mark.parametrize('should_fail', [False, True])
    def test_commit_and_rollback(self, network_validator_crud, checkpoint_crud, should_fail):
        public_key = faker.validator_public_key()
        validator = NetworkValidator(public_key=public_key, block_number=BlockNumber(1))

        try:
            with transaction() as connection:
                NetworkValidatorCrud(connection).save_network_validators([validator])
                CheckpointCrud(connection).update_network_validators_checkpoint(BlockNumber(1))
                # The transaction sees its own writes
                assert NetworkValidatorCrud(connection).is_validator_registered(public_key)
                if should_fail:
                    raise RuntimeError
        except RuntimeError:
            assert should_fail

        expected_checkpoint = None if should_fail else BlockNumber(1)
        assert network_validator_crud.is_validator_registered(public_key) is not should_fail
        assert checkpoint_crud.get_network_validators_checkpoint() == expected_checkpoint


class TestCheckpointCrud:
    def test_setup_creates_table(self, checkpoint_crud):
        checkpoint_crud.setup()

    def test_setup_no_genesis_checkpoint(self, checkpoint_crud):
        checkpoint = checkpoint_crud.get_validators_checkpoint()
        assert checkpoint is None

    def test_update_validators_checkpoint(self, checkpoint_crud):
        new_block = BlockNumber(99999)
        checkpoint_crud.update_validators_checkpoint(new_block)

        cp = checkpoint_crud.get_validators_checkpoint()
        assert cp == new_block

    def test_update_replaces_existing(self, checkpoint_crud):
        checkpoint_crud.update_validators_checkpoint(BlockNumber(100))
        checkpoint_crud.update_validators_checkpoint(BlockNumber(200))

        cp = checkpoint_crud.get_validators_checkpoint()
        assert cp == BlockNumber(200)

    def test_update_never_lowers(self, checkpoint_crud):
        checkpoint_crud.update_validators_checkpoint(BlockNumber(200))
        checkpoint_crud.update_validators_checkpoint(BlockNumber(100))

        cp = checkpoint_crud.get_validators_checkpoint()
        assert cp == BlockNumber(200)

    def test_generic_checkpoint(self, checkpoint_crud):
        name = CheckpointCrud.CHECKPOINT_NETWORK_VALIDATORS
        assert checkpoint_crud.get_checkpoint(name) is None

        checkpoint_crud.update_checkpoint(name, 0)
        assert checkpoint_crud.get_checkpoint(name) == 0

        checkpoint_crud.update_checkpoint(name, 50)
        checkpoint_crud.update_checkpoint(name, 40)
        assert checkpoint_crud.get_checkpoint(name) == 50

        checkpoint_crud.delete_checkpoint(name)
        assert checkpoint_crud.get_checkpoint(name) is None

    def test_checkpoints_are_independent(self, checkpoint_crud):
        assert checkpoint_crud.get_network_validators_checkpoint() is None

        checkpoint_crud.update_validators_checkpoint(BlockNumber(7))
        assert checkpoint_crud.get_network_validators_checkpoint() is None

        checkpoint_crud.update_network_validators_checkpoint(BlockNumber(0))
        assert checkpoint_crud.get_network_validators_checkpoint() == BlockNumber(0)
        assert checkpoint_crud.get_validators_checkpoint() == BlockNumber(7)

    def test_setup_idempotent(self, checkpoint_crud):
        checkpoint_crud.setup()

        from src.common.clients import db_client

        with db_client.get_db_connection() as conn:
            count = conn.execute(
                f'SELECT COUNT(*) FROM {checkpoint_crud.CHECKPOINTS_TABLE}'
            ).fetchone()[0]
        assert count == 0

    def test_table_name_uses_network(self, checkpoint_crud):
        expected = f'{settings.network}_checkpoints'
        assert checkpoint_crud.CHECKPOINTS_TABLE == expected

    def test_migrate_old_schema(self, checkpoint_crud_no_setup: CheckpointCrud) -> None:
        """Test migration from old (checkpoint_validators, checkpoint_v2_validators) schema."""
        from src.common.clients import db_client

        crud = checkpoint_crud_no_setup
        # Create old schema
        with db_client.get_db_connection() as conn:
            conn.execute(
                f"""CREATE TABLE {crud.CHECKPOINTS_TABLE} (
                        checkpoint_validators INTEGER NOT NULL,
                        checkpoint_v2_validators INTEGER NOT NULL,
                        UNIQUE(checkpoint_validators, checkpoint_v2_validators)
                    )"""
            )
            conn.execute(
                f'INSERT INTO {crud.CHECKPOINTS_TABLE} VALUES (42, 42)',
            )

        crud.setup()

        cp = crud.get_validators_checkpoint()
        assert cp == BlockNumber(42)

        # Verify new schema columns
        with db_client.get_db_connection() as conn:
            cursor = conn.execute(f'PRAGMA table_info({crud.CHECKPOINTS_TABLE})')
            columns = {row[1] for row in cursor.fetchall()}
        assert columns == {'name', 'block'}

    def test_migrate_old_schema_empty_table(self, checkpoint_crud_no_setup: CheckpointCrud) -> None:
        """Test migration when old schema exists but has no data."""
        from src.common.clients import db_client

        crud = checkpoint_crud_no_setup
        with db_client.get_db_connection() as conn:
            conn.execute(
                f"""CREATE TABLE {crud.CHECKPOINTS_TABLE} (
                        checkpoint_validators INTEGER NOT NULL,
                        checkpoint_v2_validators INTEGER NOT NULL
                    )"""
            )

        crud.setup()

        cp = crud.get_validators_checkpoint()
        assert cp is None


class TestVaultValidatorCrud:
    def test_setup_creates_table(self, vault_validator_crud):
        vault_validator_crud.setup()

    def test_save_and_get(self, vault_validator_crud):
        pk1 = faker.validator_public_key()
        pk2 = faker.validator_public_key()
        pk3 = faker.validator_public_key()
        validators = [
            VaultValidator(public_key=pk1, block_number=BlockNumber(30)),
            VaultValidator(public_key=pk2, block_number=BlockNumber(10)),
            VaultValidator(public_key=pk3, block_number=BlockNumber(20)),
        ]
        vault_validator_crud.save_vault_validators(validators)

        result = vault_validator_crud.get_vault_validators()
        assert len(result) == 3
        # Should be ordered by block_number ascending
        assert result[0].block_number == BlockNumber(10)
        assert result[1].block_number == BlockNumber(20)
        assert result[2].block_number == BlockNumber(30)

    def test_get_empty(self, vault_validator_crud):
        result = vault_validator_crud.get_vault_validators()
        assert result == []

    def test_save_duplicate_ignored(self, vault_validator_crud):
        pk = faker.validator_public_key()
        validators = [VaultValidator(public_key=pk, block_number=BlockNumber(1))]
        vault_validator_crud.save_vault_validators(validators)
        vault_validator_crud.save_vault_validators(validators)

        result = vault_validator_crud.get_vault_validators()
        assert len(result) == 1

    def test_table_name_uses_network(self, vault_validator_crud):
        expected = f'{settings.network}_vault_validators'
        table = vault_validator_crud.VAULT_VALIDATORS_TABLE
        assert table == expected
