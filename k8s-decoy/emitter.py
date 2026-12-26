import json
import logging
import uuid
from datetime import UTC, datetime

import nats

logger = logging.getLogger("cicdecoy.k8s.emitter")

MITRE_MAP = {
    "list_pods": {"technique_id": "T1613", "technique_name": "Container and Resource Discovery", "tactic": "discovery"},
    "list_services": {
        "technique_id": "T1613",
        "technique_name": "Container and Resource Discovery",
        "tactic": "discovery",
    },
    "list_deployments": {
        "technique_id": "T1613",
        "technique_name": "Container and Resource Discovery",
        "tactic": "discovery",
    },
    "list_namespaces": {
        "technique_id": "T1613",
        "technique_name": "Container and Resource Discovery",
        "tactic": "discovery",
    },
    "list_nodes": {
        "technique_id": "T1613",
        "technique_name": "Container and Resource Discovery",
        "tactic": "discovery",
    },
    "list_configmaps": {
        "technique_id": "T1613",
        "technique_name": "Container and Resource Discovery",
        "tactic": "discovery",
    },
    "get_configmap": {
        "technique_id": "T1613",
        "technique_name": "Container and Resource Discovery",
        "tactic": "discovery",
    },
    "list_secrets": {"technique_id": "T1552.007", "technique_name": "Container API", "tactic": "credential-access"},
    "get_secret": {"technique_id": "T1552.007", "technique_name": "Container API", "tactic": "credential-access"},
    "create_pod": {"technique_id": "T1610", "technique_name": "Deploy Container", "tactic": "execution"},
    "delete_pod": {"technique_id": "T1610", "technique_name": "Deploy Container", "tactic": "execution"},
    "create_secret": {"technique_id": "T1552.007", "technique_name": "Container API", "tactic": "credential-access"},
    "list_clusterroles": {
        "technique_id": "T1069.003",
        "technique_name": "Cloud Groups Discovery",
        "tactic": "discovery",
    },
    "list_clusterrolebindings": {
        "technique_id": "T1069.003",
        "technique_name": "Cloud Groups Discovery",
        "tactic": "discovery",
    },
    "imds_access": {
        "technique_id": "T1552.005",
        "technique_name": "Cloud Instance Metadata API",
        "tactic": "credential-access",
    },
    "imds_iam_creds": {
        "technique_id": "T1552.005",
        "technique_name": "Cloud Instance Metadata API",
        "tactic": "credential-access",
    },
    "gcp_metadata": {
        "technique_id": "T1552.005",
        "technique_name": "Cloud Instance Metadata API",
        "tactic": "credential-access",
    },
    "api_discovery": {
        "technique_id": "T1613",
        "technique_name": "Container and Resource Discovery",
        "tactic": "discovery",
    },
    "version_check": {
        "technique_id": "T1613",
        "technique_name": "Container and Resource Discovery",
        "tactic": "discovery",
    },
}

SEVERITY_MAP = {
    "list_pods": "medium",
    "list_services": "medium",
    "list_deployments": "medium",
    "list_namespaces": "medium",
    "list_nodes": "medium",
    "list_configmaps": "medium",
    "get_configmap": "medium",
    "list_secrets": "high",
    "get_secret": "critical",
    "create_pod": "critical",
    "delete_pod": "critical",
    "create_secret": "high",
    "list_clusterroles": "medium",
    "list_clusterrolebindings": "medium",
    "imds_access": "high",
    "imds_iam_creds": "critical",
    "gcp_metadata": "high",
    "api_discovery": "low",
    "version_check": "low",
    "healthz": "low",
}


def get_severity(action: str) -> str:
    return SEVERITY_MAP.get(action, "medium")


def get_mitre(action: str) -> dict | None:
    return MITRE_MAP.get(action)


class K8sEventEmitter:
    def __init__(self, decoy_name: str, decoy_tier: int, nats_url: str, nats_subject: str):
        self.decoy_name = decoy_name
        self.decoy_tier = decoy_tier
        self.nats_url = nats_url
        self.nats_subject = nats_subject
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
        except Exception:
            logger.warning("NATS connection failed, events will be logged only")
            self._connected = False

    async def _on_disconnect(self):
        self._connected = False
        logger.warning("NATS disconnected")

    async def _on_reconnect(self):
        self._connected = True
        logger.info("NATS reconnected")

    async def emit(self, event_type: str, session_id: str, source_ip: str, data: dict, severity: str = "info") -> None:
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
            "protocol": "https",
            "severity": severity,
            "data": data,
        }

        safe_name = self.decoy_name.replace(">", "").replace("*", "").replace(" ", "_")
        subject = f"{self.nats_subject}.{safe_name}.{event_type}"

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
