from dataclasses import dataclass

from eth_typing import ChecksumAddress, HexStr
from multiproof.standard import standard_leaf_hash
from web3 import Web3
from web3.types import Wei

LEAF_TYPES = ['uint256', 'address', 'uint256', 'address']


@dataclass
class VaultOsTokenPosition:
    address: ChecksumAddress
    minted_shares: Wei
    ltv: float


@dataclass
class OsTokenPosition:
    """
    Represents leaf shares to redeem for a given vault and owner.
    Mirrors the OsTokenPosition structure from the OsTokenRedeemer contract.
    Note: This is distinct from the OsTokenPosition in the VaultOsToken contract,
    which represents a debt position.
    """

    owner: ChecksumAddress
    vault: ChecksumAddress
    leaf_shares: Wei
    # Zero-based index of the position in the IPFS positions file. Used for logging only.
    index: int = 0
    processed_shares: Wei = Wei(0)
    shares_to_redeem: Wei = Wei(0)

    @property
    def unprocessed_shares(self) -> Wei:
        return Wei(max(0, self.leaf_shares - self.processed_shares))

    def as_dict(self) -> dict:
        """``as_dict``/``from_dict`` define the IPFS positions file schema (kept in one place)."""
        return {
            'owner': self.owner,
            'vault': self.vault,
            'leaf_shares': str(self.leaf_shares),
        }

    @classmethod
    def from_dict(cls, data: dict, index: int = 0) -> 'OsTokenPosition':
        return cls(
            owner=Web3.to_checksum_address(data['owner']),
            vault=Web3.to_checksum_address(data['vault']),
            leaf_shares=Wei(int(data['leaf_shares'])),
            index=index,
        )

    def merkle_leaf(self, nonce: int) -> tuple[int, ChecksumAddress, Wei, ChecksumAddress]:
        return nonce, self.vault, self.leaf_shares, self.owner

    def leaf_hash(self, nonce: int) -> bytes:
        """Get the Merkle leaf hash"""
        return standard_leaf_hash(
            values=(nonce, self.vault, self.leaf_shares, self.owner),
            types=LEAF_TYPES,
        )


@dataclass
class RedeemablePositions:
    merkle_root: HexStr
    ipfs_hash: str
