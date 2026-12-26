import logging
from dataclasses import dataclass
from datetime import UTC

logger = logging.getLogger("cicdecoy.canarytokens.correlator")


@dataclass
class CorrelationResult:
    original_session_id: str
    original_source_ip: str
    original_decoy: str
    original_timestamp: str
    external_source_ip: str
    external_timestamp: str
    time_delta_seconds: int
    credential_path: str
    credential_type: str
    attribution_confidence: str


class TokenCorrelator:
    def __init__(self, db_pool):
        self._pool = db_pool

    async def correlate(self, trigger_event: dict) -> CorrelationResult:
        decoy_name = trigger_event.get("decoy_name", "")
        session_id = trigger_event.get("session_id", "")
        file_path = trigger_event.get("file_path", "")
        external_ip = trigger_event.get("source_ip", "")
        external_ts = trigger_event.get("timestamp", "")
        token_type = trigger_event.get("token_type", "")

        confidence = "high" if (decoy_name and session_id and file_path) else "medium"

        original_ip = ""
        original_ts = ""
        time_delta = 0

        if self._pool and session_id:
            try:
                row = await self._pool.fetchrow(
                    "SELECT source_ip, timestamp FROM decoy_events "
                    "WHERE session_id = $1 AND event_type LIKE 'honeytoken.%' "
                    "ORDER BY timestamp ASC LIMIT 1",
                    session_id,
                )
                if row:
                    original_ip = row["source_ip"] or ""
                    original_ts = row["timestamp"].isoformat() if row["timestamp"] else ""

                    if original_ts and external_ts:
                        try:
                            ext_dt = _parse_timestamp(external_ts)
                            orig_dt = row["timestamp"]
                            if orig_dt.tzinfo is None:
                                orig_dt = orig_dt.replace(tzinfo=UTC)
                            if ext_dt.tzinfo is None:
                                ext_dt = ext_dt.replace(tzinfo=UTC)
                            time_delta = int((ext_dt - orig_dt).total_seconds())
                        except (ValueError, TypeError):
                            pass
                else:
                    if confidence == "high":
                        confidence = "medium"
            except Exception as exc:
                logger.warning("DB lookup failed during correlation: %s", exc)
                if confidence == "high":
                    confidence = "medium"

        return CorrelationResult(
            original_session_id=session_id,
            original_source_ip=original_ip,
            original_decoy=decoy_name,
            original_timestamp=original_ts,
            external_source_ip=external_ip,
            external_timestamp=external_ts,
            time_delta_seconds=time_delta,
            credential_path=file_path,
            credential_type=token_type,
            attribution_confidence=confidence,
        )


def _parse_timestamp(ts: str):
    from datetime import datetime

    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(ts, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt
        except ValueError:
            continue
    raise ValueError(f"Unable to parse timestamp: {ts!r}")
