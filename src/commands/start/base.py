import asyncio
import logging

from sw_utils import InterruptHandler

import src
from src.commands.start.startup_check import startup_checks
from src.common.clients import close_clients, setup_clients
from src.common.consensus import get_chain_finalized_head, wait_for_chain_finalized_head
from src.common.execution import WalletTask
from src.common.logging import setup_logging
from src.common.metrics import metrics, metrics_server
from src.common.protocol_config import update_oracles_cache
from src.common.startup_check import check_db_events_logs
from src.common.tasks import BaseTask, MetricsTask
from src.common.utils import get_build_version, log_verbose
from src.config.settings import settings
from src.exits.tasks import ExitSignatureTask
from src.harvest.tasks import HarvestTask
from src.nodewise.commands.node_start import main as run_nodes
from src.reward_splitter.tasks import SplitRewardTask
from src.telemetry.tasks import TelemetryTask
from src.validators.builders_onboarding import (
    mark_network_validators_filtered_if_empty,
    resolve_builders_onboarding,
)
from src.validators.database import (
    BuilderDepositCrud,
    CheckpointCrud,
    NetworkValidatorCrud,
    VaultValidatorCrud,
)
from src.validators.event_processors import scan_validators_events
from src.validators.ipfs import load_genesis_validators
from src.validators.keystores.base import BaseKeystore
from src.validators.keystores.load import load_keystore
from src.validators.relayer import RelayerClient
from src.validators.tasks import ValidatorRegistrationSubtask, load_vault_validators
from src.withdrawals.tasks import ValidatorWithdrawalSubtask

logger = logging.getLogger(__name__)


async def start_base() -> None:
    """Bootstrap operator service and start periodic tasks."""
    setup_logging()
    setup_sentry()
    log_start()
    await setup_clients()
    try:
        await process()
    finally:
        await close_clients()


async def process() -> None:
    background_tasks = set()

    if settings.run_nodes:
        run_nodes_task = asyncio.create_task(
            run_nodes(
                print_execution_logs=False,
                print_consensus_logs=False,
                print_validator_logs=False,
            )
        )

        # Keep track of background tasks to prevent them from being garbage collected
        background_tasks.add(run_nodes_task)
    if not settings.skip_startup_checks:
        await startup_checks()

    if settings.enable_metrics:
        await metrics_server()

    NetworkValidatorCrud().setup()
    BuilderDepositCrud().setup()
    VaultValidatorCrud().setup()
    CheckpointCrud().setup()
    mark_network_validators_filtered_if_empty()

    # load network validators from ipfs dump
    await load_genesis_validators()

    # load vault validators from ipfs dump
    await load_vault_validators()

    if not settings.skip_startup_checks:
        logger.info('Checking event logs from the database checkpoint...')
        await check_db_events_logs()

    keystore: BaseKeystore | None = None
    relayer: RelayerClient | None = None

    if settings.relayer_endpoint:
        relayer = RelayerClient()
        # Telemetry is signed by the vault validators manager. In relayer mode that role
        # belongs to the relayer, so the operator wallet cannot produce a valid signature.
        settings.disable_telemetry = True
    elif not settings.disable_validators_registration:
        keystore = await load_keystore()

    # start operator tasks
    chain_state = await wait_for_chain_finalized_head()

    logger.info('Syncing validator events...')
    await scan_validators_events(chain_state.block_number, is_startup=True)

    logger.info('Updating oracles cache...')
    await update_oracles_cache()

    logger.info('Started operator service')
    metrics.service_started.labels(network=settings.network).set(1)
    with InterruptHandler() as interrupt_handler:
        tasks = [
            ValidatorTask(
                keystore=keystore,
                relayer=relayer,
            ).run(interrupt_handler),
            ExitSignatureTask(
                keystore=keystore,
            ).run(interrupt_handler),
            MetricsTask().run(interrupt_handler),
            WalletTask().run(interrupt_handler),
        ]
        if settings.harvest_vault:
            tasks.append(HarvestTask().run(interrupt_handler))
        if settings.claim_fee_splitter:
            tasks.append(SplitRewardTask().run(interrupt_handler))
        if not settings.disable_telemetry:
            tasks.append(TelemetryTask().run(interrupt_handler))

        await asyncio.gather(*tasks)


class ValidatorTask(BaseTask):
    def __init__(
        self,
        keystore: BaseKeystore | None,
        relayer: RelayerClient | None,
    ):
        self.validator_registration_subtask = ValidatorRegistrationSubtask(
            keystore=keystore,
            relayer=relayer,
        )
        self.validator_withdrawal_subtask = ValidatorWithdrawalSubtask(relayer)

    async def process_block(self, interrupt_handler: InterruptHandler) -> None:
        chain_head = await get_chain_finalized_head()
        # Loads the dump when a builders onboarding rescan was interrupted before it
        await load_genesis_validators()
        await scan_validators_events(block_number=chain_head.block_number, is_startup=False)
        try:
            await resolve_builders_onboarding(chain_head)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # Approvals stay blocked until resolved, other subtasks must keep running
            metrics.exception_count.labels(network=settings.network).inc()
            log_verbose(exc)
        subtasks = [self.validator_registration_subtask.process()]
        if not settings.disable_withdrawals:
            subtasks.append(self.validator_withdrawal_subtask.process())
        await asyncio.gather(*subtasks)


def log_start() -> None:
    build = get_build_version()
    start_str = 'Starting operator service'

    if build:
        logger.info('%s, version %s, build %s', start_str, src.__version__, build)
    else:
        logger.info('%s, version %s', start_str, src.__version__)


def setup_sentry() -> None:
    if settings.sentry_dsn:
        # pylint: disable-next=import-outside-toplevel
        import sentry_sdk

        sentry_sdk.init(
            settings.sentry_dsn,
            traces_sample_rate=0.1,
            environment=settings.sentry_environment or settings.network,
        )
        sentry_sdk.set_tag('network', settings.network)
        sentry_sdk.set_tag('project_version', src.__version__)
