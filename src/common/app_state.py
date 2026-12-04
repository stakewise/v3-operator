from dataclasses import dataclass

from eth_typing import BlockNumber

from src.common.typings import RewardVoteInfo, Singleton


@dataclass
class OraclesCache:
    checkpoint_block: BlockNumber
    config: dict
    validators_threshold: int
    rewards_threshold: int


@dataclass
class ExitSignatureUpdateCache:
    checkpoint_block: BlockNumber | None = None
    last_event_block: BlockNumber | None = None


class AppState(metaclass=Singleton):
    def __init__(self) -> None:
        self.partial_withdrawal_block: BlockNumber | None = None
        self.reward_splitter_block: BlockNumber | None = None
        self.network_validators_block: BlockNumber | None = None
        self.exit_signature_update_cache = ExitSignatureUpdateCache()
        self.oracles_cache: OraclesCache | None = None
        # Last rewards updates keyed by Keeper `rewardsNonce`; see `KeeperContract`.
        self.rewards_update_cache: dict[int, RewardVoteInfo] = {}
