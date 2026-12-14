import logging
from decimal import Decimal
from unittest.mock import patch

import pytest

from src.common.utils import error_verbose, is_glamsterdam_reached, round_down
from src.config.settings import settings


def test_round_down():
    assert round_down(100, 2) == Decimal('100.00')
    assert round_down(Decimal('100.123'), 2) == Decimal('100.12')
    assert round_down(Decimal('100.999'), 2) == Decimal('100.99')


@pytest.mark.parametrize('verbose', [True, False])
def test_error_verbose_keeps_message(verbose: bool, caplog: pytest.LogCaptureFixture) -> None:
    """The message and its args survive in both modes; only the traceback differs."""
    with patch('src.common.utils.settings') as mock_settings:
        mock_settings.verbose = verbose
        with caplog.at_level(logging.ERROR, logger='src.common.utils'):
            try:
                raise ValueError('boom')
            except ValueError:
                error_verbose('Failed to process vault %s', '0xabc')

    record = caplog.records[0]
    assert record.getMessage() == 'Failed to process vault 0xabc'
    # Traceback is attached only in verbose mode
    assert (record.exc_info is not None) is verbose


@pytest.mark.usefixtures('fake_settings')
@pytest.mark.parametrize(
    ('slot_offset', 'expected'), [(-1, False), (0, True), (1, True)], ids=['before', 'at', 'after']
)
def test_is_glamsterdam_reached(
    monkeypatch: pytest.MonkeyPatch, slot_offset: int, expected: bool
) -> None:
    monkeypatch.setattr(settings.network_config, 'GLAMSTERDAM_EPOCH', 10)
    current_slot = settings.network_config.GLAMSTERDAM_SLOT + slot_offset
    with patch('src.common.utils.calc_slot_by_block_timestamp', return_value=current_slot):
        assert is_glamsterdam_reached() is expected
