import logging
import time
from contextlib import contextmanager
from unittest import mock

import pytest
from eth_typing import ChecksumAddress
from hexbytes import HexBytes
from sw_utils.tests import faker

from src.config.settings import settings
from src.meta_vault.contracts import MetaVaultContract
from src.meta_vault.exceptions import ClaimDelayNotPassedException
from src.meta_vault.tasks import (
    EXIT_REQUEST_OVERDUE_SECONDS,
    ProcessMetaVaultTask,
    meta_vault_tree_update_state,
    multicall_contract,
    update_meta_vaults_state,
)
from src.meta_vault.tests.factories import create_exit_request, create_vault
from src.meta_vault.typings import Vault

META_VAULT = faker.eth_address()


@pytest.mark.usefixtures('fake_settings', 'setup_test_clients')
class TestMetaVaultTreeUpdateStateCalls:
    async def test_basic(self):
        # Arrange
        meta_vault = create_vault(is_meta_vault=True, sub_vaults_count=2)
        sub_vault_0 = create_vault(address=meta_vault.sub_vaults[0])
        sub_vault_1 = create_vault(address=meta_vault.sub_vaults[1])
        meta_vaults_map = {
            meta_vault.address: meta_vault,
        }
        graph_mock = GraphMock(
            [
                meta_vault,
                sub_vault_0,
                sub_vault_1,
            ]
        )

        # Act
        with self.patch(graph_mock=graph_mock) as tx_aggregate_mock:
            await meta_vault_tree_update_state(
                root_meta_vault=meta_vault,
                meta_vaults_map=meta_vaults_map,
            )

        # Assert
        calls = tx_aggregate_mock.call_args[0][0]
        assert len(calls) == 3
        assert [c[0] for c in calls] == [
            meta_vault.sub_vaults[0],
            meta_vault.sub_vaults[1],
            meta_vault.address,
        ]

    async def test_nested_meta_vault_basic(self):
        # Arrange
        meta_vault = create_vault(is_meta_vault=True, sub_vaults_count=2)

        # sub vault 0 is meta vault, sub vault 1 is regular vault
        sub_vault_0 = create_vault(
            address=meta_vault.sub_vaults[0], is_meta_vault=True, sub_vaults_count=2
        )
        sub_vault_1 = create_vault(address=meta_vault.sub_vaults[1])

        # sub vaults of sub vault 0
        sub_vault_2 = create_vault(address=sub_vault_0.sub_vaults[0])
        sub_vault_3 = create_vault(address=sub_vault_0.sub_vaults[1])

        meta_vaults_map = {
            meta_vault.address: meta_vault,
            sub_vault_0.address: sub_vault_0,
        }
        graph_mock = GraphMock(
            [
                meta_vault,
                sub_vault_0,
                sub_vault_1,
                sub_vault_2,
                sub_vault_3,
            ]
        )

        # Act
        with self.patch(graph_mock=graph_mock) as tx_aggregate_mock:
            await meta_vault_tree_update_state(
                root_meta_vault=meta_vault,
                meta_vaults_map=meta_vaults_map,
            )

        # Assert
        calls = [c[0][0] for c in tx_aggregate_mock.call_args_list]
        assert [[addr for addr, _ in c] for c in calls] == [
            [
                sub_vault_2.address,
                sub_vault_3.address,
                sub_vault_0.address,
            ],
            [
                sub_vault_1.address,
                meta_vault.address,
            ],
        ]

    @contextmanager
    def patch(self, graph_mock: 'GraphMock'):
        with (
            mock.patch(
                'src.meta_vault.tasks.graph_get_vaults',
                graph_mock.graph_get_vaults,
            ),
            mock.patch(
                'src.meta_vault.tasks.wait_for_graph_node_sync',
                return_value=True,
            ),
            mock.patch(
                'src.meta_vault.tasks.get_claimable_sub_vault_exit_requests', return_value=[]
            ),
            mock.patch.object(
                multicall_contract,
                'tx_aggregate',
                return_value={
                    'status': 1,
                    'transactionHash': HexBytes(b'\x12' * 32),
                    'blockNumber': 123,
                },
            ) as tx_aggregate_mock,
            mock.patch.object(
                MetaVaultContract, 'sub_vaults_registry', return_value=faker.eth_address()
            ),
        ):
            yield tx_aggregate_mock


@pytest.mark.usefixtures('fake_settings', 'setup_test_clients')
class TestProcessMetaVaultFeeSplitterClaim:
    async def test_claims_when_flag_enabled(self):
        settings.claim_fee_splitter = True
        with self._patch() as claim_mock:
            await ProcessMetaVaultTask([faker.eth_address()]).process_block(mock.MagicMock())

        claim_mock.assert_awaited_once()
        assert claim_mock.call_args.kwargs['update_vault_state'] is False

    async def test_skips_when_flag_disabled(self):
        settings.claim_fee_splitter = False
        with self._patch() as claim_mock:
            await ProcessMetaVaultTask([faker.eth_address()]).process_block(mock.MagicMock())

        claim_mock.assert_not_called()

    @contextmanager
    def _patch(self):
        with (
            mock.patch('src.meta_vault.tasks.check_gas_price', return_value=True),
            mock.patch('src.meta_vault.tasks.graph_get_vaults', return_value={}),
            mock.patch('src.meta_vault.tasks.claim_reward_splitters') as claim_mock,
        ):
            yield claim_mock


@pytest.mark.usefixtures('fake_settings')
class TestUpdateMetaVaultsState:
    async def test_no_meta_vaults(self):
        with self._patch() as mocks:
            result = await update_meta_vaults_state([])
        assert result == []
        mocks['graph_get_vaults'].assert_not_awaited()

    async def test_updates_meta_vault_tree(self):
        with self._patch() as mocks:
            result = await update_meta_vaults_state([META_VAULT])
        assert result == [META_VAULT]
        mocks['tree_update'].assert_awaited_once()
        assert mocks['tree_update'].await_args.kwargs['root_meta_vault'].address == META_VAULT

    async def test_skips_meta_vault_missing_in_subgraph(self):
        with self._patch(in_subgraph=False) as mocks:
            result = await update_meta_vaults_state([META_VAULT])
        assert result == []
        mocks['tree_update'].assert_not_awaited()

    async def test_skips_meta_vault_not_upgraded_to_v5(self):
        with self._patch(upgraded=False) as mocks:
            result = await update_meta_vaults_state([META_VAULT])
        assert result == []
        mocks['tree_update'].assert_not_awaited()

    async def test_skips_meta_vault_without_sub_vaults(self):
        with self._patch(sub_vaults=[]) as mocks:
            result = await update_meta_vaults_state([META_VAULT])
        assert result == []
        mocks['tree_update'].assert_not_awaited()

    async def test_failure_does_not_raise(self):
        """A failed tree update leaves the meta vault stale and continues with the rest."""
        with self._patch(tree_update_exception=RuntimeError('boom')) as mocks:
            result = await update_meta_vaults_state([META_VAULT, META_VAULT])
        assert result == []
        assert mocks['tree_update'].await_count == 2

    @pytest.mark.parametrize(
        ('seconds_until_overdue', 'expected_level'),
        [(600, logging.WARNING), (-600, logging.ERROR)],
    )
    async def test_claim_delay_log_level(
        self,
        seconds_until_overdue: int,
        expected_level: int,
        caplog: pytest.LogCaptureFixture,
    ):
        exit_request = create_exit_request(
            timestamp=int(time.time()) - EXIT_REQUEST_OVERDUE_SECONDS + seconds_until_overdue
        )
        with (
            self._patch(tree_update_exception=ClaimDelayNotPassedException(exit_request)),
            caplog.at_level(logging.WARNING, logger='src.meta_vault.tasks'),
        ):
            result = await update_meta_vaults_state([META_VAULT])

        assert result == []
        assert [record.levelno for record in caplog.records] == [expected_level]

    @contextmanager
    def _patch(
        self,
        in_subgraph: bool = True,
        upgraded: bool = True,
        sub_vaults: list | None = None,
        tree_update_exception: BaseException | None = None,
    ):
        meta_vault = mock.MagicMock()
        meta_vault.address = META_VAULT
        meta_vault.version = 6
        meta_vault.sub_vaults = sub_vaults if sub_vaults is not None else [faker.eth_address()]
        graph_get_vaults = mock.AsyncMock(
            return_value={META_VAULT: meta_vault} if in_subgraph else {}
        )
        tree_update = mock.AsyncMock(side_effect=tree_update_exception)
        with (
            mock.patch('src.meta_vault.tasks.graph_get_vaults', new=graph_get_vaults),
            mock.patch(
                'src.meta_vault.tasks.is_meta_vault_upgraded_to_release', return_value=upgraded
            ),
            mock.patch('src.meta_vault.tasks.meta_vault_tree_update_state', new=tree_update),
        ):
            yield {'graph_get_vaults': graph_get_vaults, 'tree_update': tree_update}


class GraphMock:
    def __init__(self, vaults: list[Vault]):
        self._vaults = {vault.address: vault for vault in vaults}

    async def graph_get_vaults(self, vaults: list[ChecksumAddress]) -> dict[ChecksumAddress, Vault]:
        """
        Simulate fetching vaults from the graph
        """
        res = {}
        for vault_address in vaults:
            if vault_address not in self._vaults:
                continue
            res[vault_address] = self._vaults[vault_address]

        return res
