import asyncio
import itertools
import json
import sys
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from eth_abi import abi as eth_abi
from eth_typing import ABI, HexStr
from eth_utils import (
    abi_to_signature,
    filter_abi_by_type,
    function_signature_to_4byte_selector,
    remove_0x_prefix,
)
from sw_utils import OsTokenConverter
from web3 import AsyncWeb3, Web3
from web3.contract import AsyncContract
from web3.contract.async_contract import (
    AsyncContractEvent,
    AsyncContractEvents,
    AsyncContractFunctions,
)
from web3.types import BlockNumber, ChecksumAddress, EventData, TxReceipt, Wei

from src.common.app_state import AppState
from src.common.clients import execution_client as default_execution_client
from src.common.transaction import transact_checked
from src.common.typings import (
    ExitQueueMissingAssetsParams,
    HarvestParams,
    RewardVoteInfo,
)
from src.config.networks import ZERO_CHECKSUM_ADDRESS
from src.config.settings import (
    EVENTS_CONCURRENCY_CHUNK,
    EVENTS_CONCURRENCY_LIMIT,
    SECONDS_PER_MONTH,
    settings,
)
from src.validators.typings import V2ValidatorEventData
from src.withdrawals.typings import WithdrawalEvent

SOLIDITY_UINT256_MAX = 2**256 - 1
REWARDS_UPDATE_CACHE_SIZE = 2


class ContractWrapper:
    abi_path: str = ''
    settings_key: str = ''

    def __init__(
        self, address: ChecksumAddress | None = None, execution_client: AsyncWeb3 | None = None
    ):
        self.address = address
        self.execution_client = execution_client or default_execution_client

    @property
    def contract_address(self) -> ChecksumAddress:
        return self.address or getattr(settings.network_config, self.settings_key)

    @cached_property
    def abi(self) -> list:
        return self._load_abi(self.abi_path)

    @cached_property
    def contract(self) -> AsyncContract:
        return self.execution_client.eth.contract(abi=self.abi, address=self.contract_address)

    @property
    def functions(self) -> AsyncContractFunctions:
        return self.contract.functions

    @property
    def events(self) -> AsyncContractEvents:
        return self.contract.events

    def encode_abi(self, fn_name: str, args: list | None = None) -> HexStr:
        return self.contract.encode_abi(fn_name, args=args)

    async def _get_last_event(
        self,
        event: type[AsyncContractEvent],
        from_block: BlockNumber,
        to_block: BlockNumber,
        argument_filters: dict | None = None,
    ) -> EventData | None:
        blocks_range = settings.events_blocks_range_interval

        # Build all chunk ranges from newest to oldest
        ranges: list[tuple[BlockNumber, BlockNumber]] = []
        chunk_to = to_block
        while chunk_to >= from_block:
            chunk_from = BlockNumber(max(chunk_to - blocks_range, from_block))
            ranges.append((chunk_from, chunk_to))
            chunk_to = BlockNumber(chunk_to - blocks_range - 1)

        async def fetch_chunk(chunk_from: BlockNumber, chunk_to: BlockNumber) -> list[EventData]:
            return await event.get_logs(
                from_block=chunk_from,
                to_block=chunk_to,
                argument_filters=argument_filters,
            )

        # Process chunks in batches (newest-first), abort on first hit
        for batch in itertools.batched(ranges, EVENTS_CONCURRENCY_LIMIT):
            batch_results = await asyncio.gather(*[fetch_chunk(f, t) for f, t in batch])
            for chunk_events in batch_results:
                if chunk_events:
                    return chunk_events[-1]
        return None

    async def _get_events(
        self,
        event: type[AsyncContractEvent],
        from_block: BlockNumber,
        to_block: BlockNumber,
    ) -> list[EventData]:
        events: list[EventData] = []
        blocks_range = settings.events_blocks_range_interval
        while to_block >= from_block:
            range_events = await event.get_logs(
                from_block=from_block,
                to_block=BlockNumber(min(from_block + blocks_range, to_block)),
            )
            if range_events:
                events.extend(range_events)
            from_block = BlockNumber(from_block + blocks_range + 1)
        return events

    def _load_abi(self, abi_path: str) -> list:
        # get subclass file path
        file = sys.modules[self.__class__.__module__].__file__
        if not file:
            raise RuntimeError("Can't get abi file path")
        # load abi
        current_dir = Path(file).parent
        with (current_dir / abi_path).open(encoding='utf-8') as f:
            return json.load(f)


class ErrorMixin:
    """
    Decodes custom error reverts using the contract ABI merged with the shared
    StakeWise ``Errors`` library ABI.
    """

    if TYPE_CHECKING:
        # provided by ContractWrapper, which this mixin is combined with
        @property
        def abi(self) -> list: ...

    @cached_property
    def shared_error_abi(self) -> ABI:
        """
        Parses the StakeWise ``Errors`` library ABI (``abi/Errors.json``, mirrors
        v3-core ``contracts/libraries/Errors.sol``). These errors are reverted
        from a linked library, so their selectors are absent from every vault ABI
        and must be tracked here to decode reverts such as ``InvalidValidators``
        raised by ``fundValidators``. Keep ``Errors.json`` in sync with the source.
        """
        path = Path(__file__).parent / 'abi' / 'Errors.json'
        with open(path, encoding='utf-8') as f:
            return json.load(f)

    @cached_property
    def error_abi(self) -> ABI:
        """Contract ABI merged with the shared StakeWise ``Errors`` library ABI."""
        return [*self.abi, *self.shared_error_abi]

    def decode_custom_error(self, data: str) -> str | None:
        """
        Decode a custom error revert from its hex ``data``, returning a
        human-readable ``ErrorName(name=value, ...)`` string, or ``None`` if no
        error in the ABI matches the selector.

        This is a backport of web3.py's ``decode_custom_error`` (ethereum/web3.py
        #3821, not released yet). web3 only auto-decodes custom errors on
        ``eth_call`` and against the contract's own ABI, so we call this
        explicitly on the transact path and against the merged ``error_abi``.
        """
        hex_data = remove_0x_prefix(HexStr(data.lower()))
        if len(hex_data) < 8:
            return None

        error_selector = hex_data[:8]
        for error_entry in filter_abi_by_type('error', self.error_abi):
            selector = function_signature_to_4byte_selector(abi_to_signature(error_entry)).hex()
            if selector != error_selector:
                continue

            inputs = error_entry.get('inputs', [])
            if not inputs:
                return f'{error_entry['name']}()'
            try:
                decoded = eth_abi.decode(
                    [inp['type'] for inp in inputs], bytes.fromhex(hex_data[8:])
                )
            except Exception:  # pylint: disable=broad-except
                return f'{error_entry['name']}()'
            params = ', '.join(
                f'{inp['name']}={value!r}' if inp.get('name') else repr(value)
                for inp, value in zip(inputs, decoded)
            )
            return f'{error_entry['name']}({params})'

        return None


class VaultStateMixin:
    encode_abi: Callable

    def get_update_state_call(self, harvest_params: HarvestParams) -> HexStr:
        update_state_call = self.encode_abi(
            fn_name='updateState',
            args=[
                (
                    harvest_params.rewards_root,
                    harvest_params.reward,
                    harvest_params.unlocked_mev_reward,
                    harvest_params.proof,
                )
            ],
        )
        return update_state_call


class BaseEncoder:
    """Base class for contract ABI encoders."""

    contract_class: type['ContractWrapper']

    def __init__(self) -> None:
        # Use dummy address since we only need to encode ABI calls, no actual contract interaction
        self.contract = self.contract_class(address=ZERO_CHECKSUM_ADDRESS)


class VaultContract(ContractWrapper, VaultStateMixin, ErrorMixin):
    abi_path = 'abi/IEthVault.json'

    async def vault_id(self) -> HexStr:
        raw = await self.contract.functions.vaultId().call()
        return Web3.to_hex(raw)

    async def get_registered_validators_public_keys(
        self, from_block: BlockNumber, to_block: BlockNumber
    ) -> list[HexStr]:
        """Fetches the validator registered events."""
        v1_validators_from_block = max(
            from_block, settings.network_config.KEEPER_GENESIS_BLOCK, settings.vault_first_block
        )
        v2_validators_from_block = max(
            from_block, settings.network_config.PECTRA_BLOCK, settings.vault_first_block
        )
        semaphore = asyncio.BoundedSemaphore(EVENTS_CONCURRENCY_LIMIT)
        pending = set()
        for block_number in range(v1_validators_from_block, to_block + 1, EVENTS_CONCURRENCY_CHUNK):
            task = asyncio.create_task(
                self._get_public_keys_chunk(
                    event=self.events.ValidatorRegistered,  # type: ignore
                    from_block=BlockNumber(block_number),
                    to_block=BlockNumber(
                        min(block_number + EVENTS_CONCURRENCY_CHUNK - 1, to_block)
                    ),
                    semaphore=semaphore,
                )
            )
            pending.add(task)

        for block_number in range(v2_validators_from_block, to_block + 1, EVENTS_CONCURRENCY_CHUNK):
            task = asyncio.create_task(
                self._get_public_keys_chunk(
                    event=self.events.V2ValidatorRegistered,  # type: ignore
                    from_block=BlockNumber(block_number),
                    to_block=BlockNumber(
                        min(block_number + EVENTS_CONCURRENCY_CHUNK - 1, to_block)
                    ),
                    semaphore=semaphore,
                )
            )
            pending.add(task)

        keys: list[HexStr] = []
        while pending:
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                keys.extend(task.result())

        return keys

    async def get_funding_events(
        self, from_block: BlockNumber, to_block: BlockNumber
    ) -> list[V2ValidatorEventData]:
        events = await self._get_events(
            event=self.events.ValidatorFunded,  # type: ignore
            from_block=from_block,
            to_block=to_block,
        )
        return [
            V2ValidatorEventData(
                public_key=Web3.to_hex(event['args']['publicKey']),
                amount=Wei(event['args']['amount']),
            )
            for event in events
        ]

    async def get_v2_validator_registered_public_keys(
        self, from_block: BlockNumber, to_block: BlockNumber | None = None
    ) -> list[HexStr]:
        events = await self._get_events(
            self.events.V2ValidatorRegistered,  # type: ignore
            from_block=from_block,
            to_block=to_block or await self.execution_client.eth.get_block_number(),
        )
        return [Web3.to_hex(event['args']['publicKey']) for event in events]

    async def mev_escrow(self) -> ChecksumAddress:
        return await self.contract.functions.mevEscrow().call()

    async def is_state_update_required(self, block_number: BlockNumber | None = None) -> bool:
        return await self.contract.functions.isStateUpdateRequired().call(
            block_identifier=block_number
        )

    async def get_os_token_position(
        self, owner: ChecksumAddress, block_number: BlockNumber | None = None
    ) -> Wei:
        return Wei(
            await self.contract.functions.osTokenPositions(owner).call(
                block_identifier=block_number
            )
        )

    async def get_user_assets(
        self, owner: ChecksumAddress, block_number: BlockNumber | None = None
    ) -> Wei:
        shares = await self.contract.functions.getShares(owner).call(block_identifier=block_number)
        return Wei(
            await self.contract.functions.convertToAssets(shares).call(
                block_identifier=block_number
            )
        )

    async def version(self) -> int:
        return await self.contract.functions.version().call()

    async def validators_manager(self) -> ChecksumAddress:
        return await self.contract.functions.validatorsManager().call()

    async def get_exit_queue_index(self, position_ticket: int) -> int:
        return await self.contract.functions.getExitQueueIndex(position_ticket).call()

    async def get_queued_exit_assets(
        self, harvest_params: HarvestParams | None, block_number: BlockNumber
    ) -> Wei:
        """
        Value of the queued exit shares, the part of the exit queue that keeps accruing rewards.
        Legacy asset-denominated exits are fixed and excluded.
        """
        calls: list[HexStr] = []
        if harvest_params is not None:
            calls.append(self.get_update_state_call(harvest_params))
        calls.append(self.encode_abi(fn_name='getExitQueueData', args=[]))
        calls.append(self.encode_abi(fn_name='totalAssets', args=[]))
        calls.append(self.encode_abi(fn_name='totalShares', args=[]))

        multicall_response = await self.contract.functions.multicall(calls).call(
            block_identifier=block_number
        )
        queued_shares, *_ = eth_abi.decode(
            ['uint128', 'uint128', 'uint128', 'uint128', 'uint256'], multicall_response[-3]
        )
        converter = OsTokenConverter(
            total_assets=Wei(Web3.to_int(multicall_response[-2])),
            total_shares=Wei(Web3.to_int(multicall_response[-1])),
        )
        return converter.to_assets(Wei(queued_shares))

    async def get_validator_withdrawal_submitted_events(
        self,
        from_block: BlockNumber,
    ) -> list[WithdrawalEvent]:
        from_block = max(from_block, settings.network_config.KEEPER_GENESIS_BLOCK)
        if settings.network_config.PECTRA_BLOCK:
            from_block = max(from_block, settings.network_config.PECTRA_BLOCK)
        events = await self._get_events(
            self.events.ValidatorWithdrawalSubmitted,  # type: ignore
            from_block=from_block,
            to_block=await self.execution_client.eth.get_block_number(),
        )
        return [
            WithdrawalEvent(
                public_key=Web3.to_hex(event['args']['publicKey']),
                amount=event['args']['amount'],
                block_number=BlockNumber(event['blockNumber']),
            )
            for event in events
        ]

    async def _get_public_keys_chunk(
        self,
        event: type[AsyncContractEvent],
        from_block: BlockNumber,
        to_block: BlockNumber,
        semaphore: asyncio.BoundedSemaphore,
    ) -> list[HexStr]:
        async with semaphore:
            events = await self._get_events(
                event=event,
                from_block=from_block,
                to_block=to_block,
            )
            return [Web3.to_hex(event['args']['publicKey']) for event in events]


class VaultEncoder(BaseEncoder):
    """Helper class to encode Vault contract ABI calls."""

    contract_class = VaultContract

    def update_state(self, harvest_params: HarvestParams) -> HexStr:
        return self.contract.encode_abi(
            fn_name='updateState',
            args=[
                (
                    harvest_params.rewards_root,
                    harvest_params.reward,
                    harvest_params.unlocked_mev_reward,
                    harvest_params.proof,
                ),
            ],
        )


class ValidatorsRegistryContract(ContractWrapper):
    abi_path = 'abi/IValidatorsRegistry.json'
    settings_key = 'VALIDATORS_REGISTRY_CONTRACT_ADDRESS'

    async def get_registry_root(self) -> HexStr:
        """Fetches the latest validators registry root."""
        deposit_root = await self.contract.functions.get_deposit_root().call()
        return Web3.to_hex(deposit_root)

    async def get_deposit_events(
        self, from_block: BlockNumber, to_block: BlockNumber | None = None
    ) -> list[EventData]:
        return await self._get_events(
            self.events.DepositEvent,  # type: ignore
            from_block=from_block,
            to_block=to_block or await self.execution_client.eth.get_block_number(),
        )


class KeeperContract(ContractWrapper, ErrorMixin):
    abi_path = 'abi/IKeeper.json'
    settings_key = 'KEEPER_CONTRACT_ADDRESS'

    async def get_config_updated_event(
        self, from_block: BlockNumber | None = None, to_block: BlockNumber | None = None
    ) -> EventData | None:
        """Fetches the last oracles config updated event."""
        return await self._get_last_event(
            self.events.ConfigUpdated,  # type: ignore
            from_block=from_block or settings.network_config.KEEPER_GENESIS_BLOCK,
            to_block=to_block or await self.execution_client.eth.get_block_number(),
        )

    async def get_rewards_nonce(self, block_number: BlockNumber | None = None) -> int:
        """`rewardsNonce` is incremented in the same tx that emits `RewardsUpdated`."""
        return await self.contract.functions.rewardsNonce().call(block_identifier=block_number)

    async def get_last_rewards_update(
        self, block_number: BlockNumber | None = None
    ) -> RewardVoteInfo | None:
        """Fetches the last rewards update.

        The result is cached in `AppState` by `rewardsNonce` (the last 2 nonces are kept,
        as callers read both at the latest and at an older block), so the logs are scanned
        only when the nonce is not cached yet. A cached event is returned even if it is
        older than the one-month scan window: it is still the latest on-chain update
        for that nonce. The nonce is read at the requested block, which may be unfinalized;
        this is acceptable as the oracles' payload for a given nonce is deterministic.
        `None` is never cached.
        """
        to_block = block_number or await self.execution_client.eth.get_block_number()
        nonce = await self.get_rewards_nonce(to_block)

        cache = AppState().rewards_update_cache
        if nonce in cache:
            return cache[nonce]

        rewards_update = await self._scan_last_rewards_update(to_block)
        if rewards_update is None:
            return None

        cache[nonce] = rewards_update
        for stale_nonce in sorted(cache)[:-REWARDS_UPDATE_CACHE_SIZE]:
            del cache[stale_nonce]
        return rewards_update

    async def get_exit_signatures_updated_event(
        self,
        vault: ChecksumAddress,
        from_block: BlockNumber | None = None,
        to_block: BlockNumber | None = None,
    ) -> EventData | None:
        from_block = from_block or settings.network_config.KEEPER_GENESIS_BLOCK
        to_block = to_block or await self.execution_client.eth.get_block_number()

        last_event = await self._get_last_event(
            self.events.ExitSignaturesUpdated,  # type: ignore
            from_block=from_block,
            to_block=to_block,
            argument_filters={'vault': vault},
        )

        return last_event

    async def can_harvest(
        self, vault_address: ChecksumAddress, block_number: BlockNumber | None = None
    ) -> bool:
        return await self.contract.functions.canHarvest(vault_address).call(
            block_identifier=block_number
        )

    async def _scan_last_rewards_update(self, to_block: BlockNumber) -> RewardVoteInfo | None:
        # Rewards are updated regularly, so looking one month back is enough
        # and avoids scanning all the way to the keeper genesis block.
        approx_blocks_per_month = SECONDS_PER_MONTH // settings.network_config.SECONDS_PER_BLOCK
        from_block = BlockNumber(
            max(
                settings.network_config.KEEPER_GENESIS_BLOCK,
                to_block - approx_blocks_per_month,
            )
        )
        last_event = await self._get_last_event(
            self.events.RewardsUpdated,  # type: ignore
            from_block=from_block,
            to_block=to_block,
        )
        if not last_event:
            return None

        return RewardVoteInfo(
            ipfs_hash=last_event['args']['rewardsIpfsHash'],
            rewards_root=last_event['args']['rewardsRoot'],
        )


class OsTokenVaultControllerContract(ContractWrapper):
    abi_path = 'abi/IOsTokenVaultController.json'
    settings_key = 'OS_TOKEN_VAULT_CONTROLLER_CONTRACT_ADDRESS'

    async def total_assets(self, block_number: BlockNumber | None = None) -> Wei:
        return await self.contract.functions.totalAssets().call(block_identifier=block_number)

    async def total_shares(self, block_number: BlockNumber | None = None) -> Wei:
        return await self.contract.functions.totalShares().call(block_identifier=block_number)


class RewardSplitterContract(ContractWrapper, ErrorMixin):
    abi_path = 'abi/IRewardSplitter.json'


class RewardSplitterEncoder(BaseEncoder):
    """
    Helper class to encode RewardSplitter contract ABI calls
    """

    contract_class = RewardSplitterContract

    def update_vault_state(self, harvest_params: HarvestParams) -> HexStr:
        return self.contract.encode_abi(
            fn_name='updateVaultState',
            args=[
                (
                    harvest_params.rewards_root,
                    harvest_params.reward,
                    harvest_params.unlocked_mev_reward,
                    harvest_params.proof,
                ),
            ],
        )

    def enter_exit_queue_on_behalf(self, rewards: int | None, address: ChecksumAddress) -> HexStr:
        rewards = rewards or SOLIDITY_UINT256_MAX
        return self.contract.encode_abi(
            fn_name='enterExitQueueOnBehalf',
            args=[rewards, address],
        )

    def claim_exited_assets_on_behalf(
        self, position_ticket: int, timestamp: int, exit_queue_index: int
    ) -> HexStr:
        return self.contract.encode_abi(
            fn_name='claimExitedAssetsOnBehalf',
            args=[position_ticket, timestamp, exit_queue_index],
        )


class MulticallContract(ContractWrapper, ErrorMixin):
    abi_path = 'abi/Multicall.json'
    settings_key = 'MULTICALL_CONTRACT_ADDRESS'

    async def aggregate(
        self,
        data: list[tuple[ChecksumAddress, HexStr]],
        block_number: BlockNumber | None = None,
    ) -> tuple[BlockNumber, list]:
        return await self.contract.functions.aggregate(data).call(block_identifier=block_number)

    async def tx_aggregate(
        self,
        data: list[tuple[ChecksumAddress, HexStr]],
    ) -> TxReceipt | None:
        tx_function = self.contract.functions.aggregate(data)
        return await transact_checked(tx_function, contract=self, action='aggregate multicall')


class ValidatorsCheckerContract(ContractWrapper):
    abi_path = 'abi/IValidatorsChecker.json'
    settings_key = 'VALIDATORS_CHECKER_CONTRACT_ADDRESS'

    async def multicall(
        self,
        calls: list[HexStr],
        block_number: BlockNumber | None = None,
    ) -> list[bytes]:
        return await self.contract.functions.multicall(calls).call(block_identifier=block_number)

    async def get_exit_queue_cumulative_tickets(
        self,
        vault_address: ChecksumAddress,
        harvest_params: HarvestParams | None,
        block_number: BlockNumber,
    ) -> int:
        calls = []
        if harvest_params is not None:
            calls.append(
                self._get_update_vault_state_call(
                    vault=vault_address,
                    harvest_params=harvest_params,
                )
            )

        calls.append(self.encode_abi('getExitQueueCumulativeTickets', args=[vault_address]))
        response = await self.multicall(calls=calls, block_number=block_number)
        return Web3.to_int(response[-1])

    async def get_exit_queue_missing_assets(
        self,
        exit_queue_missing_assets_params: ExitQueueMissingAssetsParams,
        harvest_params: HarvestParams | None,
        block_number: BlockNumber,
    ) -> Wei:
        calls: list[HexStr] = []
        vault = exit_queue_missing_assets_params.vault

        if harvest_params is not None:
            calls.append(
                self._get_update_vault_state_call(
                    vault=vault,
                    harvest_params=harvest_params,
                )
            )

        calls.append(self._get_exit_queue_missing_assets_call(exit_queue_missing_assets_params))
        multicall_response = await self.contract.functions.multicall(calls).call(
            block_identifier=block_number
        )

        return Wei(Web3.to_int(multicall_response[-1]))

    def _get_update_vault_state_call(
        self, vault: ChecksumAddress, harvest_params: HarvestParams
    ) -> HexStr:
        return self.encode_abi(
            'updateVaultState',
            [
                vault,
                (
                    harvest_params.rewards_root,
                    harvest_params.reward,
                    harvest_params.unlocked_mev_reward,
                    harvest_params.proof,
                ),
            ],
        )

    def _get_exit_queue_missing_assets_call(self, params: ExitQueueMissingAssetsParams) -> HexStr:
        return self.encode_abi(
            'getExitQueueMissingAssets',
            [
                params.vault,
                params.withdrawing_assets,
                params.redemption_assets,
                params.exit_queue_cumulative_ticket,
            ],
        )


validators_registry_contract = ValidatorsRegistryContract()
keeper_contract = KeeperContract()
multicall_contract = MulticallContract()
validators_checker_contract = ValidatorsCheckerContract()
os_token_vault_controller_contract = OsTokenVaultControllerContract()
