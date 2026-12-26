"""NATS-based control plane for the CI/CDecoy deception mesh.

Handles runtime mesh operations: decoy announcements, breadcrumb
injection into running decoys, and full topology broadcasts.
"""

import json
import logging
from typing import Any

from lib.mesh.breadcrumbs import Breadcrumb
from lib.mesh.discovery import ANNOUNCE_SUBJECT_PREFIX, DecoyInfo

logger = logging.getLogger("cicdecoy.mesh.control")

BREADCRUMB_SUBJECT_PREFIX = "cicdecoy.mesh.breadcrumb"
TOPOLOGY_SUBJECT = "cicdecoy.mesh.topology"


class MeshController:
    """Publishes and consumes mesh control messages over NATS."""

    def __init__(self, nats_client: Any):
        self._nc = nats_client
        self._announcements: dict[str, DecoyInfo] = {}

    async def announce(self, decoy_info: DecoyInfo) -> None:
        subject = f"{ANNOUNCE_SUBJECT_PREFIX}.{decoy_info.name}"
        payload = json.dumps(decoy_info.to_dict()).encode()
        await self._nc.publish(subject, payload)
        logger.info("Published mesh announcement for %s", decoy_info.name)

    async def inject_breadcrumb(self, target_decoy: str, breadcrumb: Breadcrumb) -> None:
        subject = f"{BREADCRUMB_SUBJECT_PREFIX}.{target_decoy}"
        payload = json.dumps(breadcrumb.to_dict()).encode()
        await self._nc.publish(subject, payload)
        logger.info(
            "Injected breadcrumb into %s (references %s)",
            target_decoy,
            breadcrumb.references_decoy,
        )

    async def publish_topology(self, fleet: list[DecoyInfo]) -> None:
        payload = json.dumps([d.to_dict() for d in fleet]).encode()
        await self._nc.publish(TOPOLOGY_SUBJECT, payload)
        logger.info("Published topology update with %d decoys", len(fleet))

    async def get_fleet_announcements(self) -> list[DecoyInfo]:
        return list(self._announcements.values())

    async def subscribe_announcements(self) -> None:
        subject = f"{ANNOUNCE_SUBJECT_PREFIX}.*"

        async def _handler(msg):
            try:
                data = json.loads(msg.data.decode())
                info = DecoyInfo.from_dict(data)
                self._announcements[info.name] = info
                logger.debug("Received announcement from %s", info.name)
            except Exception as exc:
                logger.warning("Invalid announcement message: %s", exc)

        await self._nc.subscribe(subject, cb=_handler)
        logger.info("Listening for mesh announcements")

    async def subscribe_breadcrumbs(self, decoy_name: str, callback) -> None:
        subject = f"{BREADCRUMB_SUBJECT_PREFIX}.{decoy_name}"

        async def _handler(msg):
            try:
                data = json.loads(msg.data.decode())
                breadcrumb = Breadcrumb.from_dict(data)
                await callback(breadcrumb)
            except Exception as exc:
                logger.warning("Invalid breadcrumb message: %s", exc)

        await self._nc.subscribe(subject, cb=_handler)
        logger.info("Listening for breadcrumbs on %s", subject)

    async def subscribe_topology(self, callback) -> None:
        async def _handler(msg):
            try:
                data = json.loads(msg.data.decode())
                fleet = [DecoyInfo.from_dict(d) for d in data]
                await callback(fleet)
            except Exception as exc:
                logger.warning("Invalid topology message: %s", exc)

        await self._nc.subscribe(TOPOLOGY_SUBJECT, cb=_handler)
        logger.info("Listening for topology updates")
