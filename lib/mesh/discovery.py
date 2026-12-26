"""Fleet discovery for the CI/CDecoy deception mesh.

Discovers deployed decoys via the Kubernetes API, a static YAML
manifest, or NATS-based self-announcement.  Provides both a
one-shot query and a continuous watch interface.
"""

import json
import logging
from collections.abc import Callable, Coroutine
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger("cicdecoy.mesh.discovery")

ANNOUNCE_SUBJECT_PREFIX = "cicdecoy.mesh.announce"


@dataclass
class DecoyInfo:
    name: str
    service_type: str
    hostname: str
    ip: str
    port: int
    tier: int
    namespace: str = "default"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "DecoyInfo":
        return cls(
            name=data["name"],
            service_type=data["service_type"],
            hostname=data["hostname"],
            ip=data["ip"],
            port=int(data["port"]),
            tier=int(data["tier"]),
            namespace=data.get("namespace", "default"),
        )


class FleetDiscovery:
    """Discovers deployed decoys from one of three backends:
    - kubernetes: queries the K8s API for Decoy CRs
    - static: reads a YAML file listing decoys
    - nats: collects announcements from running decoys
    """

    def __init__(
        self,
        backend: str = "static",
        static_path: str | None = None,
        k8s_namespace: str = "default",
        k8s_label_selector: str = "cicdecoy.io/managed=true",
        nats_client: Any = None,
    ):
        self._backend = backend
        self._static_path = static_path
        self._k8s_namespace = k8s_namespace
        self._k8s_label_selector = k8s_label_selector
        self._nc = nats_client
        self._nats_fleet: dict[str, DecoyInfo] = {}
        self._watchers: list[Callable] = []

    async def get_fleet(self) -> list[DecoyInfo]:
        if self._backend == "kubernetes":
            return await self._get_fleet_k8s()
        if self._backend == "nats":
            return list(self._nats_fleet.values())
        return self._get_fleet_static()

    async def watch_fleet(self, callback: Callable[[list[DecoyInfo]], Coroutine]) -> None:
        self._watchers.append(callback)
        if self._backend == "nats" and self._nc:
            await self._subscribe_announcements()

    def _get_fleet_static(self) -> list[DecoyInfo]:
        if not self._static_path:
            return []
        path = Path(self._static_path)
        if not path.exists():
            logger.warning("Static fleet file not found: %s", self._static_path)
            return []
        raw = yaml.safe_load(path.read_text())
        if not raw or "decoys" not in raw:
            return []
        fleet = []
        for entry in raw["decoys"]:
            try:
                fleet.append(DecoyInfo.from_dict(entry))
            except (KeyError, ValueError) as exc:
                logger.warning("Skipping malformed static entry: %s", exc)
        return fleet

    async def _get_fleet_k8s(self) -> list[DecoyInfo]:
        try:
            import kubernetes
        except ImportError:
            logger.error("kubernetes package required for k8s backend")
            return []

        try:
            kubernetes.config.load_incluster_config()
        except kubernetes.config.ConfigException:
            kubernetes.config.load_kube_config()

        custom = kubernetes.client.CustomObjectsApi()
        resp = custom.list_namespaced_custom_object(
            group="cicdecoy.io",
            version="v1alpha1",
            namespace=self._k8s_namespace,
            plural="decoys",
            label_selector=self._k8s_label_selector,
        )
        fleet = []
        for item in resp.get("items", []):
            spec = item.get("spec", {})
            meta = item.get("metadata", {})
            svc = spec.get("service", {})
            identity = spec.get("identity", {})
            fidelity = spec.get("fidelity", {})
            fleet.append(
                DecoyInfo(
                    name=meta.get("name", ""),
                    service_type=svc.get("type", "unknown"),
                    hostname=identity.get("hostname", meta.get("name", "")),
                    ip=f"decoy-{meta.get('name', '')}.{self._k8s_namespace}.svc.cluster.local",
                    port=svc.get("port", 0),
                    tier=fidelity.get("tier", 1),
                    namespace=meta.get("namespace", self._k8s_namespace),
                )
            )
        return fleet

    async def _subscribe_announcements(self) -> None:
        if not self._nc:
            return
        subject = f"{ANNOUNCE_SUBJECT_PREFIX}.*"

        async def _on_announce(msg):
            try:
                data = json.loads(msg.data.decode())
                info = DecoyInfo.from_dict(data)
                prev = set(self._nats_fleet.keys())
                self._nats_fleet[info.name] = info
                if set(self._nats_fleet.keys()) != prev:
                    fleet = list(self._nats_fleet.values())
                    for cb in self._watchers:
                        await cb(fleet)
            except Exception as exc:
                logger.warning("Bad mesh announcement: %s", exc)

        await self._nc.subscribe(subject, cb=_on_announce)
        logger.info("Subscribed to mesh announcements on %s", subject)
