import json
import logging
import uuid
from datetime import UTC, datetime

import nats

logger = logging.getLogger("cicdecoy.db.emitter")

NATS_SUBJECT_PREFIX = "cicdecoy.decoy.events"


class EventEmitter:
    def __init__(self, decoy_name, decoy_tier, nats_url):
        self.decoy_name = decoy_name
        self.decoy_tier = decoy_tier
        self.nats_url = nats_url
        self.nc = None
        self.js = None
        self._connected = False

    async def connect(self):
        try:
            self.nc = await nats.connect(
                self.nats_url,
                connect_timeout=10,
                reconnect_time_wait=2,
                max_reconnect_attempts=-1,
                disconnected_cb=self._on_disconnect,
                reconnected_cb=self._on_reconnect,
            )
            self.js = self.nc.jetstream()
            self._connected = True
            logger.info("NATS JetStream connected: %s", self.nats_url)
        except Exception as e:
            logger.warning("NATS connection failed: %s", e)
            self._connected = False

    async def _on_disconnect(self):
        self._connected = False
        logger.warning("NATS disconnected")

    async def _on_reconnect(self):
        self._connected = True
        logger.info("NATS reconnected")

    async def emit(self, event_type, session_id, source_ip, data, severity="info", protocol="mysql"):
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(UTC).isoformat(),
            "version": "1.0",
            "decoy_name": self.decoy_name,
            "decoy_tier": self.decoy_tier,
            "session_id": session_id,
            "event_type": event_type,
            "source_ip": source_ip,
            "source_port": data.get("source_port", 0),
            "protocol": protocol,
            "severity": severity,
            "data": data,
        }

        safe_name = self.decoy_name.replace(">", "").replace("*", "").replace(" ", "_")
        subject = f"{NATS_SUBJECT_PREFIX}.{safe_name}.{event_type}"

        if self._connected and self.nc:
            payload = json.dumps(event).encode()
            try:
                if self.js:
                    await self.js.publish(subject, payload)
                else:
                    await self.nc.publish(subject, payload)
            except Exception as e:
                logger.warning("NATS publish failed: %s", e)

        logger.info("EVENT %s session=%s severity=%s", event_type, session_id[:8], severity)

    async def close(self):
        if self.nc and self._connected:
            await self.nc.drain()
            self._connected = False
