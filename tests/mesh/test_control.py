"""Tests for the NATS mesh control plane."""

import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from lib.mesh.breadcrumbs import Breadcrumb
from lib.mesh.control import (
    BREADCRUMB_SUBJECT_PREFIX,
    TOPOLOGY_SUBJECT,
    MeshController,
)
from lib.mesh.discovery import ANNOUNCE_SUBJECT_PREFIX, DecoyInfo


def _decoy(name="ssh-decoy-01"):
    return DecoyInfo(
        name=name,
        service_type="ssh",
        hostname="bastion-01",
        ip="10.0.1.5",
        port=22,
        tier=2,
    )


def _breadcrumb():
    return Breadcrumb(
        target_decoy="ssh-decoy-01",
        artifact_type="hosts_entry",
        content="10.0.2.8 webapp-prod-01",
        references_decoy="http-decoy-01",
        is_honeytoken=True,
    )


class TestMeshControllerAnnounce:
    @pytest.mark.asyncio
    async def test_announce_publishes_correct_subject(self):
        nc = AsyncMock()
        ctrl = MeshController(nc)
        decoy = _decoy()
        await ctrl.announce(decoy)
        nc.publish.assert_awaited_once()
        subject = nc.publish.call_args[0][0]
        assert subject == f"{ANNOUNCE_SUBJECT_PREFIX}.ssh-decoy-01"

    @pytest.mark.asyncio
    async def test_announce_payload_format(self):
        nc = AsyncMock()
        ctrl = MeshController(nc)
        decoy = _decoy()
        await ctrl.announce(decoy)
        payload = json.loads(nc.publish.call_args[0][1].decode())
        assert payload["name"] == "ssh-decoy-01"
        assert payload["service_type"] == "ssh"
        assert payload["port"] == 22

    @pytest.mark.asyncio
    async def test_subscribe_announcements(self):
        nc = AsyncMock()
        handler = None

        async def fake_sub(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_sub
        ctrl = MeshController(nc)
        await ctrl.subscribe_announcements()
        assert handler is not None

        msg = MagicMock()
        msg.data = json.dumps(_decoy().to_dict()).encode()
        await handler(msg)

        fleet = await ctrl.get_fleet_announcements()
        assert len(fleet) == 1
        assert fleet[0].name == "ssh-decoy-01"


class TestMeshControllerBreadcrumb:
    @pytest.mark.asyncio
    async def test_inject_breadcrumb_subject(self):
        nc = AsyncMock()
        ctrl = MeshController(nc)
        bc = _breadcrumb()
        await ctrl.inject_breadcrumb("ssh-decoy-01", bc)
        subject = nc.publish.call_args[0][0]
        assert subject == f"{BREADCRUMB_SUBJECT_PREFIX}.ssh-decoy-01"

    @pytest.mark.asyncio
    async def test_inject_breadcrumb_payload(self):
        nc = AsyncMock()
        ctrl = MeshController(nc)
        bc = _breadcrumb()
        await ctrl.inject_breadcrumb("ssh-decoy-01", bc)
        payload = json.loads(nc.publish.call_args[0][1].decode())
        assert payload["artifact_type"] == "hosts_entry"
        assert payload["references_decoy"] == "http-decoy-01"
        assert payload["is_honeytoken"] is True

    @pytest.mark.asyncio
    async def test_subscribe_breadcrumbs(self):
        nc = AsyncMock()
        handler = None

        async def fake_sub(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_sub
        ctrl = MeshController(nc)
        callback = AsyncMock()
        await ctrl.subscribe_breadcrumbs("ssh-decoy-01", callback)
        assert handler is not None

        msg = MagicMock()
        msg.data = json.dumps(_breadcrumb().to_dict()).encode()
        await handler(msg)
        callback.assert_awaited_once()
        received = callback.call_args[0][0]
        assert isinstance(received, Breadcrumb)
        assert received.artifact_type == "hosts_entry"


class TestMeshControllerTopology:
    @pytest.mark.asyncio
    async def test_publish_topology(self):
        nc = AsyncMock()
        ctrl = MeshController(nc)
        fleet = [_decoy("a"), _decoy("b")]
        await ctrl.publish_topology(fleet)
        nc.publish.assert_awaited_once()
        subject = nc.publish.call_args[0][0]
        assert subject == TOPOLOGY_SUBJECT
        payload = json.loads(nc.publish.call_args[0][1].decode())
        assert len(payload) == 2

    @pytest.mark.asyncio
    async def test_subscribe_topology(self):
        nc = AsyncMock()
        handler = None

        async def fake_sub(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_sub
        ctrl = MeshController(nc)
        callback = AsyncMock()
        await ctrl.subscribe_topology(callback)

        fleet = [_decoy("x"), _decoy("y")]
        msg = MagicMock()
        msg.data = json.dumps([d.to_dict() for d in fleet]).encode()
        await handler(msg)
        callback.assert_awaited_once()
        received = callback.call_args[0][0]
        assert len(received) == 2

    @pytest.mark.asyncio
    async def test_bad_topology_message_ignored(self):
        nc = AsyncMock()
        handler = None

        async def fake_sub(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_sub
        ctrl = MeshController(nc)
        callback = AsyncMock()
        await ctrl.subscribe_topology(callback)

        msg = MagicMock()
        msg.data = b"not json"
        await handler(msg)
        callback.assert_not_awaited()
