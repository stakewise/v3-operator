from unittest import mock

import pytest
from eth_typing import BlockNumber
from sw_utils.tests import faker
from web3 import Web3

from src.config.settings import settings
from src.validators.database import CheckpointCrud, NetworkValidatorCrud
from src.validators.ipfs import load_genesis_validators


@pytest.mark.usefixtures('validators_db')
async def test_load_genesis_validators():
    checkpoints = settings.network_config.CHECKPOINTS
    public_key = faker.validator_public_key()
    dump = (100).to_bytes(4, 'big') + Web3.to_bytes(hexstr=public_key)
    assert len(dump) == 52

    with (
        mock.patch.object(checkpoints, 'GENESIS_VALIDATORS_IPFS_HASH', 'ipfs-hash'),
        mock.patch('src.validators.ipfs.fetch_ipfs_dump', return_value=dump) as fetch_mock,
    ):
        await load_genesis_validators()

    fetch_mock.assert_awaited_once_with('ipfs-hash')
    last_validator = NetworkValidatorCrud().get_last_network_validator()
    assert last_validator is not None
    assert last_validator.public_key == public_key
    assert last_validator.block_number == BlockNumber(100)
    assert (
        CheckpointCrud().get_network_validators_checkpoint()
        == checkpoints.GENESIS_VALIDATORS_LAST_BLOCK
    )
