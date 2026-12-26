"""Session context propagation for the CI/CDecoy deception mesh.

When an attacker tunnels or pivots from one decoy to another, session
context is forwarded so the CTI pipeline can correlate both sessions
as a single multi-hop engagement.
"""

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger("cicdecoy.mesh.session")

SESSION_SUBJECT_PREFIX = "cicdecoy.mesh.session"


@dataclass
class SessionContext:
    original_session_id: str
    source_decoy: str
    source_ip: str
    credentials_used: list[str] = field(default_factory=list)
    files_accessed: list[str] = field(default_factory=list)
    techniques_observed: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "SessionContext":
        return cls(
            original_session_id=data["original_session_id"],
            source_decoy=data["source_decoy"],
            source_ip=data["source_ip"],
            credentials_used=data.get("credentials_used", []),
            files_accessed=data.get("files_accessed", []),
            techniques_observed=data.get("techniques_observed", []),
        )


class SessionPropagator:
    """Propagates attacker session context between decoys over NATS."""

    def __init__(self, nats_client: Any):
        self._nc = nats_client
        self._queues: dict[str, asyncio.Queue] = {}

    async def propagate(
        self,
        source_decoy: str,
        target_decoy: str,
        session_id: str,
        context: dict,
    ) -> None:
        ctx = SessionContext(
            original_session_id=session_id,
            source_decoy=source_decoy,
            source_ip=context.get("source_ip", ""),
            credentials_used=context.get("credentials_used", []),
            files_accessed=context.get("files_accessed", []),
            techniques_observed=context.get("techniques_observed", []),
        )
        subject = f"{SESSION_SUBJECT_PREFIX}.{target_decoy}"
        payload = json.dumps(ctx.to_dict()).encode()
        await self._nc.publish(subject, payload)
        logger.info(
            "Propagated session %s from %s to %s",
            session_id,
            source_decoy,
            target_decoy,
        )

    async def receive_context(self, decoy_name: str) -> AsyncIterator[SessionContext]:
        queue: asyncio.Queue = asyncio.Queue()
        self._queues[decoy_name] = queue
        subject = f"{SESSION_SUBJECT_PREFIX}.{decoy_name}"

        async def _handler(msg):
            try:
                data = json.loads(msg.data.decode())
                ctx = SessionContext.from_dict(data)
                await queue.put(ctx)
            except Exception as exc:
                logger.warning("Invalid session context message: %s", exc)

        await self._nc.subscribe(subject, cb=_handler)
        logger.info("Receiving session contexts on %s", subject)

        while True:
            ctx = await queue.get()
            yield ctx
