"""Tests for session context propagation in the deception mesh."""

import asyncio
import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from lib.mesh.session import SESSION_SUBJECT_PREFIX, SessionContext, SessionPropagator


def _context_dict():
    return {
        "source_ip": "198.51.100.42",
        "credentials_used": ["admin:password123"],
        "files_accessed": ["/etc/passwd", "/home/deploy/.ssh/id_rsa"],
        "techniques_observed": ["T1082", "T1552.001"],
    }


class TestSessionContext:
    def test_roundtrip(self):
        ctx = SessionContext(
            original_session_id="sess-abc123",
            source_decoy="ssh-decoy-01",
            source_ip="198.51.100.42",
            credentials_used=["admin:pass"],
            files_accessed=["/etc/shadow"],
            techniques_observed=["T1003"],
        )
        d = ctx.to_dict()
        restored = SessionContext.from_dict(d)
        assert restored.original_session_id == ctx.original_session_id
        assert restored.source_decoy == ctx.source_decoy
        assert restored.credentials_used == ctx.credentials_used

    def test_from_dict_defaults(self):
        data = {
            "original_session_id": "s1",
            "source_decoy": "d1",
            "source_ip": "1.2.3.4",
        }
        ctx = SessionContext.from_dict(data)
        assert ctx.credentials_used == []
        assert ctx.files_accessed == []
        assert ctx.techniques_observed == []


class TestSessionPropagator:
    @pytest.mark.asyncio
    async def test_propagate_publishes_correct_subject(self):
        nc = AsyncMock()
        prop = SessionPropagator(nc)
        await prop.propagate(
            source_decoy="ssh-decoy-01",
            target_decoy="http-decoy-01",
            session_id="sess-xyz",
            context=_context_dict(),
        )
        nc.publish.assert_awaited_once()
        subject = nc.publish.call_args[0][0]
        assert subject == f"{SESSION_SUBJECT_PREFIX}.http-decoy-01"

    @pytest.mark.asyncio
    async def test_propagate_payload_format(self):
        nc = AsyncMock()
        prop = SessionPropagator(nc)
        await prop.propagate(
            source_decoy="ssh-decoy-01",
            target_decoy="http-decoy-01",
            session_id="sess-xyz",
            context=_context_dict(),
        )
        payload = json.loads(nc.publish.call_args[0][1].decode())
        assert payload["original_session_id"] == "sess-xyz"
        assert payload["source_decoy"] == "ssh-decoy-01"
        assert payload["source_ip"] == "198.51.100.42"
        assert "T1082" in payload["techniques_observed"]

    @pytest.mark.asyncio
    async def test_propagate_empty_context(self):
        nc = AsyncMock()
        prop = SessionPropagator(nc)
        await prop.propagate(
            source_decoy="a",
            target_decoy="b",
            session_id="s1",
            context={},
        )
        payload = json.loads(nc.publish.call_args[0][1].decode())
        assert payload["credentials_used"] == []
        assert payload["source_ip"] == ""

    @pytest.mark.asyncio
    async def test_receive_context(self):
        nc = AsyncMock()
        handler = None

        async def fake_sub(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_sub
        prop = SessionPropagator(nc)

        received = []

        async def collect():
            async for ctx in prop.receive_context("http-decoy-01"):
                received.append(ctx)
                break

        task = asyncio.create_task(collect())
        await asyncio.sleep(0.01)

        assert handler is not None
        msg = MagicMock()
        msg.data = json.dumps(
            {
                "original_session_id": "sess-abc",
                "source_decoy": "ssh-decoy-01",
                "source_ip": "198.51.100.42",
                "credentials_used": ["root:toor"],
                "files_accessed": [],
                "techniques_observed": ["T1082"],
            }
        ).encode()
        await handler(msg)
        await asyncio.wait_for(task, timeout=2.0)

        assert len(received) == 1
        assert received[0].original_session_id == "sess-abc"
        assert received[0].source_decoy == "ssh-decoy-01"

    @pytest.mark.asyncio
    async def test_receive_bad_message_ignored(self):
        nc = AsyncMock()
        handler = None

        async def fake_sub(subject, cb=None):
            nonlocal handler
            handler = cb

        nc.subscribe = fake_sub
        prop = SessionPropagator(nc)

        async def start_receiver():
            async for _ in prop.receive_context("test-decoy"):
                break

        task = asyncio.create_task(start_receiver())
        await asyncio.sleep(0.01)

        msg = MagicMock()
        msg.data = b"bad json"
        await handler(msg)

        good_msg = MagicMock()
        good_msg.data = json.dumps(
            {
                "original_session_id": "s1",
                "source_decoy": "d1",
                "source_ip": "1.2.3.4",
            }
        ).encode()
        await handler(good_msg)
        await asyncio.wait_for(task, timeout=2.0)

    @pytest.mark.asyncio
    async def test_multiple_propagations(self):
        nc = AsyncMock()
        prop = SessionPropagator(nc)
        for i in range(5):
            await prop.propagate(
                source_decoy="src",
                target_decoy=f"tgt-{i}",
                session_id=f"sess-{i}",
                context=_context_dict(),
            )
        assert nc.publish.await_count == 5
