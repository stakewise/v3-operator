"""
Generates the list of builders onboarded at the Glamsterdam fork for the network.
The list is used by `src/validators/fork_builders.py`.

Needs a consensus node that has the beacon state of the fork slot. Usage:

    PYTHONPATH=. poetry run python scripts/generate_fork_builders.py --network hoodi

The endpoints are read from the `CONSENSUS_ENDPOINTS` and `EXECUTION_ENDPOINTS` variables.
"""

import asyncio
import json
from pathlib import Path

import click
from eth_typing import BLSPubkey, BLSSignature, HexStr
from eth_utils import add_0x_prefix
from sw_utils import (
    ExtendedAsyncBeacon,
    get_consensus_client,
    get_execution_client,
    is_valid_deposit_data_signature,
)
from sw_utils.consensus import get_chain_epoch_head
from sw_utils.typings import Bytes32
from web3 import Web3
from web3.types import Gwei

from src.config.networks import AVAILABLE_NETWORKS, NETWORKS, NetworkConfig

OUTPUT_DIR = Path(__file__).parent.parent / 'src' / 'validators' / 'data' / 'fork_builders'
USER_AGENT = 'StakeWise Operator'
VALIDATORS_BATCH_SIZE = 100


@click.command(help='Generates the list of builders onboarded at the Glamsterdam fork.')
@click.option('--network', type=click.Choice(AVAILABLE_NETWORKS), required=True)
@click.option('--consensus-endpoints', envvar='CONSENSUS_ENDPOINTS', required=True)
@click.option('--execution-endpoints', envvar='EXECUTION_ENDPOINTS', required=True)
def main(network: str, consensus_endpoints: str, execution_endpoints: str) -> None:
    asyncio.run(generate(network, consensus_endpoints.split(','), execution_endpoints.split(',')))


# pylint: disable-next=too-many-locals
async def generate(
    network: str, consensus_endpoints: list[str], execution_endpoints: list[str]
) -> None:
    network_config = NETWORKS[network]
    fork_epoch = network_config.GLAMSTERDAM_EPOCH
    fork_state_id = str(network_config.GLAMSTERDAM_SLOT)
    consensus_client = get_consensus_client(consensus_endpoints, user_agent=USER_AGENT)
    execution_client = get_execution_client(execution_endpoints, user_agent=USER_AGENT)

    try:
        checkpoints = await consensus_client.get_finality_checkpoint()
        finalized_epoch = int(checkpoints['data']['finalized']['epoch'])
        if finalized_epoch < fork_epoch:
            raise click.ClickException(
                f'Glamsterdam epoch {fork_epoch} is not finalized, finalized epoch is '
                f'{finalized_epoch}'
            )

        builders = await consensus_client.get_builders(state_id=fork_state_id)
        builder_keys = {add_0x_prefix(b['builder']['pubkey']) for b in builders}
        validator_keys = await _get_validator_keys(consensus_client, builder_keys, fork_state_id)
        pending_deposits = await consensus_client.get_pending_deposits(fork_state_id)
        pending_keys = _get_valid_pending_keys(pending_deposits, builder_keys, network_config)

        # The fork block extends the last payload built by the pre-fork rules
        fork_head = await get_chain_epoch_head(
            fork_epoch,
            consensus_client=consensus_client,
            execution_client=execution_client,
            network_config=network_config,
        )
    finally:
        await execution_client.provider.disconnect()

    public_keys = sorted(builder_keys - validator_keys - pending_keys)
    output = OUTPUT_DIR / f'{network}.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    data = {
        'fork_epoch': fork_epoch,
        'first_block': fork_head.block_number + 1,
        'public_keys': public_keys,
    }
    output.write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8')

    click.echo(
        f'Builders at the fork: {len(builder_keys)}, also validators: {len(validator_keys)}, '
        f'also pending validators: {len(pending_keys)}. '
        f'Saved {len(public_keys)} public key(s) to {output}'
    )


async def _get_validator_keys(
    consensus_client: ExtendedAsyncBeacon, public_keys: set[HexStr], state_id: str
) -> set[HexStr]:
    keys = sorted(public_keys)
    result: set[HexStr] = set()
    for i in range(0, len(keys), VALIDATORS_BATCH_SIZE):
        response = await consensus_client.get_validators_by_ids(
            keys[i : i + VALIDATORS_BATCH_SIZE], state_id=state_id
        )
        result.update(add_0x_prefix(v['validator']['pubkey']) for v in response['data'])
    return result


def _get_valid_pending_keys(
    pending_deposits: list[dict], public_keys: set[HexStr], network_config: NetworkConfig
) -> set[HexStr]:
    """Builders that also have a valid pending deposit, so they become validators too."""
    result: set[HexStr] = set()
    for deposit in pending_deposits:
        public_key = add_0x_prefix(deposit['pubkey'])
        if public_key not in public_keys or public_key in result:
            continue
        if is_valid_deposit_data_signature(
            BLSPubkey(Web3.to_bytes(hexstr=public_key)),
            Bytes32(Web3.to_bytes(hexstr=deposit['withdrawal_credentials'])),
            BLSSignature(Web3.to_bytes(hexstr=deposit['signature'])),
            Gwei(int(deposit['amount'])),
            network_config.GENESIS_FORK_VERSION,
        ):
            result.add(public_key)
    return result


if __name__ == '__main__':
    main()  # pylint: disable=no-value-for-parameter
