import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))

from lib.canarytokens.correlator import CorrelationResult, TokenCorrelator, _parse_timestamp


@pytest.fixture
def mock_pool():
    pool = AsyncMock()
    return pool


@pytest.fixture
def correlator(mock_pool):
    return TokenCorrelator(db_pool=mock_pool)


SAMPLE_TRIGGER = {
    "decoy_name": "ssh-bastion-01",
    "session_id": "session-abc",
    "file_path": "home/deploy/.aws/credentials",
    "source_ip": "198.51.100.7",
    "timestamp": "2026-01-15T15:17:00Z",
    "token_type": "aws_keys",
}


class TestTokenCorrelator:
    async def test_full_correlation(self, correlator, mock_pool):
        original_ts = datetime(2026, 1, 15, 14, 32, 0, tzinfo=UTC)
        mock_pool.fetchrow.return_value = {
            "source_ip": "203.0.113.42",
            "timestamp": original_ts,
        }

        result = await correlator.correlate(SAMPLE_TRIGGER)

        assert isinstance(result, CorrelationResult)
        assert result.original_session_id == "session-abc"
        assert result.original_source_ip == "203.0.113.42"
        assert result.original_decoy == "ssh-bastion-01"
        assert result.external_source_ip == "198.51.100.7"
        assert result.credential_path == "home/deploy/.aws/credentials"
        assert result.credential_type == "aws_keys"
        assert result.attribution_confidence == "high"
        assert result.time_delta_seconds == 2700

    async def test_no_db_match(self, correlator, mock_pool):
        mock_pool.fetchrow.return_value = None

        result = await correlator.correlate(SAMPLE_TRIGGER)

        assert result.attribution_confidence == "medium"
        assert result.original_source_ip == ""
        assert result.original_timestamp == ""

    async def test_partial_memo(self, correlator, mock_pool):
        trigger = {
            "decoy_name": "ssh-prod",
            "session_id": "",
            "file_path": "",
            "source_ip": "10.0.0.1",
            "timestamp": "2026-01-15T15:00:00Z",
            "token_type": "dns",
        }

        result = await correlator.correlate(trigger)

        assert result.attribution_confidence == "medium"
        assert result.original_session_id == ""

    async def test_db_error_degrades_confidence(self, correlator, mock_pool):
        mock_pool.fetchrow.side_effect = Exception("connection refused")

        result = await correlator.correlate(SAMPLE_TRIGGER)

        assert result.attribution_confidence == "medium"
        assert result.external_source_ip == "198.51.100.7"

    async def test_no_pool(self):
        correlator = TokenCorrelator(db_pool=None)

        result = await correlator.correlate(SAMPLE_TRIGGER)

        assert result.attribution_confidence == "high"
        assert result.original_source_ip == ""
        assert result.time_delta_seconds == 0

    async def test_time_delta_calculation(self, correlator, mock_pool):
        original_ts = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC)
        mock_pool.fetchrow.return_value = {
            "source_ip": "1.2.3.4",
            "timestamp": original_ts,
        }

        trigger = dict(SAMPLE_TRIGGER)
        trigger["timestamp"] = "2026-01-15T12:00:00Z"

        result = await correlator.correlate(trigger)

        assert result.time_delta_seconds == 7200


class TestParseTimestamp:
    def test_iso_utc(self):
        dt = _parse_timestamp("2026-01-15T15:17:00Z")
        assert dt.year == 2026
        assert dt.month == 1
        assert dt.hour == 15
        assert dt.tzinfo is not None

    def test_space_separated(self):
        dt = _parse_timestamp("2026-01-15 15:17:00")
        assert dt.year == 2026

    def test_iso_no_tz(self):
        dt = _parse_timestamp("2026-01-15T15:17:00")
        assert dt.tzinfo is not None

    def test_invalid_raises(self):
        with pytest.raises(ValueError, match="Unable to parse"):
            _parse_timestamp("not-a-timestamp")
