"""Tests for deception mesh fleet discovery."""

import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from lib.mesh.discovery import DecoyInfo, FleetDiscovery


def _make_decoy(name="ssh-decoy-01", svc="ssh", host="bastion-01", ip="10.0.1.5", port=22, tier=2, ns="default"):
    return DecoyInfo(
        name=name,
        service_type=svc,
        hostname=host,
        ip=ip,
        port=port,
        tier=tier,
        namespace=ns,
    )


SAMPLE_FLEET = [
    _make_decoy("ssh-decoy-01", "ssh", "bastion-01", "10.0.1.5", 22, 2),
    _make_decoy("http-decoy-01", "http", "webapp-prod-01", "10.0.2.8", 8080, 2),
    _make_decoy("mysql-decoy-01", "mysql", "db-prod-01", "10.0.3.12", 3306, 1),
]


class TestDecoyInfo:
    def test_roundtrip(self):
        info = _make_decoy()
        d = info.to_dict()
        restored = DecoyInfo.from_dict(d)
        assert restored.name == info.name
        assert restored.service_type == info.service_type
        assert restored.port == info.port

    def test_from_dict_coerces_types(self):
        data = {
            "name": "d1",
            "service_type": "ssh",
            "hostname": "h1",
            "ip": "1.2.3.4",
            "port": "22",
            "tier": "2",
        }
        info = DecoyInfo.from_dict(data)
        assert info.port == 22
        assert info.tier == 2

    def test_default_namespace(self):
        data = {
            "name": "d1",
            "service_type": "ssh",
            "hostname": "h1",
            "ip": "1.2.3.4",
            "port": 22,
            "tier": 2,
        }
        info = DecoyInfo.from_dict(data)
        assert info.namespace == "default"


class TestStaticDiscovery:
    @pytest.mark.asyncio
    async def test_load_from_yaml(self, tmp_path):
        fleet_file = tmp_path / "fleet.yaml"
        fleet_file.write_text(yaml.dump({"decoys": [d.to_dict() for d in SAMPLE_FLEET]}))
        fd = FleetDiscovery(backend="static", static_path=str(fleet_file))
        fleet = await fd.get_fleet()
        assert len(fleet) == 3
        assert fleet[0].name == "ssh-decoy-01"
        assert fleet[2].service_type == "mysql"

    @pytest.mark.asyncio
    async def test_missing_file_returns_empty(self):
        fd = FleetDiscovery(backend="static", static_path="/nonexistent/fleet.yaml")
        fleet = await fd.get_fleet()
        assert fleet == []

    @pytest.mark.asyncio
    async def test_no_path_returns_empty(self):
        fd = FleetDiscovery(backend="static")
        fleet = await fd.get_fleet()
        assert fleet == []

    @pytest.mark.asyncio
    async def test_malformed_entry_skipped(self, tmp_path):
        fleet_file = tmp_path / "fleet.yaml"
        fleet_file.write_text(
            yaml.dump(
                {
                    "decoys": [
                        {
                            "name": "good",
                            "service_type": "ssh",
                            "hostname": "h",
                            "ip": "1.2.3.4",
                            "port": 22,
                            "tier": 2,
                        },
                        {"bad": "entry"},
                    ]
                }
            )
        )
        fd = FleetDiscovery(backend="static", static_path=str(fleet_file))
        fleet = await fd.get_fleet()
        assert len(fleet) == 1


class TestNatsDiscovery:
    @pytest.mark.asyncio
    async def test_announcement_updates_fleet(self):
        nc = AsyncMock()
        handler = None

        async def fake_subscribe(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_subscribe
        fd = FleetDiscovery(backend="nats", nats_client=nc)
        callback = AsyncMock()
        await fd.watch_fleet(callback)
        assert handler is not None

        msg = MagicMock()
        msg.data = json.dumps(_make_decoy().to_dict()).encode()
        await handler(msg)

        fleet = await fd.get_fleet()
        assert len(fleet) == 1
        assert fleet[0].name == "ssh-decoy-01"
        callback.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_duplicate_announcement_no_extra_callback(self):
        nc = AsyncMock()
        handler = None

        async def fake_subscribe(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_subscribe
        fd = FleetDiscovery(backend="nats", nats_client=nc)
        callback = AsyncMock()
        await fd.watch_fleet(callback)

        msg = MagicMock()
        msg.data = json.dumps(_make_decoy().to_dict()).encode()
        await handler(msg)
        await handler(msg)

        assert callback.await_count == 1

    @pytest.mark.asyncio
    async def test_bad_announcement_ignored(self):
        nc = AsyncMock()
        handler = None

        async def fake_subscribe(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_subscribe
        fd = FleetDiscovery(backend="nats", nats_client=nc)
        await fd.watch_fleet(AsyncMock())

        msg = MagicMock()
        msg.data = b"not json"
        await handler(msg)

        fleet = await fd.get_fleet()
        assert len(fleet) == 0


class TestK8sDiscovery:
    @pytest.mark.asyncio
    async def test_k8s_fleet_discovery(self):
        mock_items = {
            "items": [
                {
                    "metadata": {"name": "ssh-prod-01", "namespace": "decoys"},
                    "spec": {
                        "service": {"type": "ssh", "port": 2222},
                        "identity": {"hostname": "bastion-prod"},
                        "fidelity": {"tier": 2},
                    },
                }
            ]
        }
        mock_k8s = MagicMock()
        mock_k8s.config.load_incluster_config.side_effect = Exception("not in cluster")
        mock_k8s.config.load_kube_config.return_value = None
        mock_k8s.config.ConfigException = Exception
        mock_api = MagicMock()
        mock_api.list_namespaced_custom_object.return_value = mock_items
        mock_k8s.client.CustomObjectsApi.return_value = mock_api

        with patch.dict(
            "sys.modules",
            {"kubernetes": mock_k8s, "kubernetes.config": mock_k8s.config, "kubernetes.client": mock_k8s.client},
        ):
            fd = FleetDiscovery(backend="kubernetes", k8s_namespace="decoys")
            fleet = await fd.get_fleet()

        assert len(fleet) == 1
        assert fleet[0].name == "ssh-prod-01"
        assert fleet[0].hostname == "bastion-prod"
        assert fleet[0].port == 2222
