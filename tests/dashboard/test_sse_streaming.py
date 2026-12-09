"""
CI/CDecoy — SSE Streaming Tests

Tests the internal mechanics of SSE subscriber management, event ordering,
backpressure handling, and buffer limits. These exercise the queue/subscriber
logic directly (via nats_handler and module-level state) rather than parsing
full HTTP SSE responses.
"""

import asyncio
import json
from unittest.mock import MagicMock

import main as dashboard
import pytest
from conftest import make_nats_event

# ── Helpers ─────────────────────────────────────────


@pytest.fixture(autouse=True)
def _reset_globals():
    """Reset dashboard module-level state between tests."""
    dashboard.event_buffer.clear()
    dashboard.subscribers.clear()
    dashboard.db_pool = None
    dashboard.nc = None
    yield
    dashboard.event_buffer.clear()
    dashboard.subscribers.clear()
    dashboard.db_pool = None
    dashboard.nc = None


def _make_msg(event=None, subject="cicdecoy.decoy.events.command"):
    """Build a mock NATS message from an event dict."""
    if event is None:
        event = make_nats_event()
    msg = MagicMock()
    msg.data = json.dumps(event).encode()
    msg.subject = subject
    return msg


# ── Tests ───────────────────────────────────────────


@pytest.mark.asyncio
async def test_sse_subscriber_receives_buffered_events():
    """When a client connects, it should receive the last N events from event_buffer."""
    # Pre-populate the buffer with 10 events
    for i in range(10):
        dashboard.event_buffer.append(
            {
                "subject": "cicdecoy.decoy.events.command",
                "ts": f"2026-08-19T00:00:{i:02d}Z",
                "payload": {"event_id": f"evt-{i}", "seq": i},
            }
        )

    # Simulate what event_stream's generate() does: yield last 50 from buffer
    buffered = list(dashboard.event_buffer)[-50:]
    assert len(buffered) == 10
    assert buffered[0]["payload"]["seq"] == 0
    assert buffered[-1]["payload"]["seq"] == 9


@pytest.mark.asyncio
async def test_sse_multiple_subscribers_all_receive_event():
    """When an event arrives via NATS, ALL connected subscribers should get it."""
    queues = [asyncio.Queue(maxsize=100) for _ in range(5)]
    dashboard.subscribers.update(queues)

    event = make_nats_event(command="id", source_ip="10.0.0.1")
    await dashboard.nats_handler(_make_msg(event))

    for i, q in enumerate(queues):
        assert not q.empty(), f"Subscriber {i} queue should not be empty"
        received = q.get_nowait()
        assert received["payload"]["event_id"] == event["event_id"]
        assert received["payload"]["source_ip"] == "10.0.0.1"


@pytest.mark.asyncio
async def test_sse_full_queue_subscriber_removed():
    """When a subscriber's queue is full, it should be removed from the set."""
    full_q = asyncio.Queue(maxsize=1)
    full_q.put_nowait({"dummy": True})  # fill it to capacity

    healthy_q = asyncio.Queue(maxsize=100)
    dashboard.subscribers.update([full_q, healthy_q])

    assert full_q in dashboard.subscribers
    assert healthy_q in dashboard.subscribers

    await dashboard.nats_handler(_make_msg())

    # Full queue should have been evicted
    assert full_q not in dashboard.subscribers
    # Healthy queue should remain and have received the event
    assert healthy_q in dashboard.subscribers
    assert not healthy_q.empty()


@pytest.mark.asyncio
async def test_sse_subscriber_cleanup_on_disconnect():
    """When a subscriber disconnects, it should be removed from the set.

    The production code removes subscribers inside the generate() finally
    block. We simulate that path by directly exercising the lock-protected
    discard.
    """
    q = asyncio.Queue(maxsize=100)
    async with dashboard._subscribers_lock:
        dashboard.subscribers.add(q)

    assert q in dashboard.subscribers

    # Simulate the cleanup that happens in generate()'s finally block
    async with dashboard._subscribers_lock:
        dashboard.subscribers.discard(q)

    assert q not in dashboard.subscribers


@pytest.mark.asyncio
async def test_sse_event_ordering_preserved():
    """Events should arrive at subscribers in the order they were published."""
    q = asyncio.Queue(maxsize=100)
    dashboard.subscribers.add(q)

    # Publish 20 events in sequence
    for i in range(20):
        event = make_nats_event(command=f"cmd-{i}")
        event["event_id"] = f"evt-order-{i}"
        await dashboard.nats_handler(_make_msg(event))

    # Drain the queue and verify ordering
    received = []
    while not q.empty():
        received.append(q.get_nowait())

    assert len(received) == 20
    for i, ev in enumerate(received):
        assert (
            ev["payload"]["event_id"] == f"evt-order-{i}"
        ), f"Event at position {i} has wrong event_id: {ev['payload']['event_id']}"


@pytest.mark.asyncio
async def test_sse_buffer_max_size():
    """event_buffer should not exceed MAX_BUFFER entries."""
    overflow = 100
    total = dashboard.MAX_BUFFER + overflow

    for i in range(total):
        event = make_nats_event(command=f"cmd-{i}")
        event["event_id"] = f"evt-buf-{i}"
        await dashboard.nats_handler(_make_msg(event))

    # Buffer is a deque with maxlen=MAX_BUFFER; it must not exceed that
    assert len(dashboard.event_buffer) == dashboard.MAX_BUFFER

    # The oldest events should have been evicted; newest should remain
    first = dashboard.event_buffer[0]
    assert first["payload"]["event_id"] == f"evt-buf-{overflow}"
    last = dashboard.event_buffer[-1]
    assert last["payload"]["event_id"] == f"evt-buf-{total - 1}"


@pytest.mark.asyncio
async def test_broadcast_with_no_subscribers():
    """Broadcasting when no subscribers exist should not error."""
    assert len(dashboard.subscribers) == 0

    # Should complete without raising
    event = make_nats_event(command="whoami")
    await dashboard.nats_handler(_make_msg(event))

    # Event should still land in the buffer even with zero subscribers
    assert len(dashboard.event_buffer) == 1
    assert dashboard.event_buffer[0]["payload"]["event_id"] == event["event_id"]
