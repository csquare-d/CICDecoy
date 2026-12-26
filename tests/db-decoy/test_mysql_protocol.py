import asyncio
import os
import struct
import sys
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "db-decoy"))

from protocol_mysql import (
    CLIENT_PLUGIN_AUTH,
    CLIENT_SECURE_CONNECTION,
    COM_QUERY,
    COM_QUIT,
    PROTOCOL_VERSION,
    SERVER_VERSION,
    MySQLProtocol,
    _encode_length_encoded_int,
    _encode_length_encoded_string,
    _make_eof_packet,
    _make_err_packet,
    _make_greeting_packet,
    _make_ok_packet,
    _make_packet,
    _make_result_set,
    _parse_handshake_response,
)


class TestGreetingPacket:
    def test_starts_with_protocol_version(self):
        salt = os.urandom(20)
        payload = _make_greeting_packet(1, salt)
        assert payload[0] == PROTOCOL_VERSION

    def test_contains_server_version(self):
        salt = os.urandom(20)
        payload = _make_greeting_packet(1, salt)
        assert SERVER_VERSION.encode("ascii") in payload

    def test_contains_salt_prefix(self):
        salt = os.urandom(20)
        payload = _make_greeting_packet(1, salt)
        assert salt[:8] in payload

    def test_contains_auth_plugin_name(self):
        salt = os.urandom(20)
        payload = _make_greeting_packet(1, salt)
        assert b"mysql_native_password" in payload


class TestPacketConstruction:
    def test_make_packet_header(self):
        payload = b"\x00"
        pkt = _make_packet(0, payload)
        assert len(pkt) == 5
        length = pkt[0] | (pkt[1] << 8) | (pkt[2] << 16)
        assert length == 1
        assert pkt[3] == 0

    def test_make_packet_sequence_id(self):
        pkt = _make_packet(5, b"\x00\x01")
        assert pkt[3] == 5

    def test_ok_packet_starts_with_0x00(self):
        pkt = _make_ok_packet(1)
        assert pkt[4] == 0x00

    def test_err_packet_starts_with_0xff(self):
        pkt = _make_err_packet(1, 1045, "Access denied")
        assert pkt[4] == 0xFF

    def test_err_packet_contains_message(self):
        pkt = _make_err_packet(1, 1045, "Access denied")
        assert b"Access denied" in pkt

    def test_eof_packet_starts_with_0xfe(self):
        pkt = _make_eof_packet(1)
        assert pkt[4] == 0xFE


class TestResultSet:
    def test_basic_result_set(self):
        data = _make_result_set(1, ["col1", "col2"], [["a", "b"], ["c", "d"]])
        assert isinstance(data, bytes)
        assert len(data) > 0

    def test_empty_result_set(self):
        data = _make_result_set(1, ["col1"], [])
        assert isinstance(data, bytes)


class TestLengthEncoding:
    def test_small_int(self):
        assert _encode_length_encoded_int(0) == b"\x00"
        assert _encode_length_encoded_int(250) == bytes([250])

    def test_medium_int(self):
        result = _encode_length_encoded_int(251)
        assert result[0:1] == b"\xfc"

    def test_string_encoding(self):
        result = _encode_length_encoded_string("hello")
        assert result[0] == 5
        assert result[1:] == b"hello"


class TestHandshakeParsing:
    def _build_handshake(self, username, auth_data, database=None):
        payload = bytearray()
        capabilities = CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH
        payload.extend(struct.pack("<I", capabilities))
        payload.extend(struct.pack("<I", 1024 * 1024))
        payload.append(0x21)
        payload.extend(b"\x00" * 23)
        payload.extend(username.encode("utf-8"))
        payload.append(0x00)
        payload.append(len(auth_data))
        payload.extend(auth_data)
        if database:
            payload.extend(database.encode("utf-8"))
            payload.append(0x00)
        return bytes(payload)

    def test_extract_username(self):
        handshake = self._build_handshake("admin", b"\x01\x02\x03")
        username, auth_data, db = _parse_handshake_response(handshake)
        assert username == "admin"

    def test_extract_auth_data(self):
        handshake = self._build_handshake("root", b"\xaa\xbb\xcc")
        username, auth_data, db = _parse_handshake_response(handshake)
        assert auth_data == b"\xaa\xbb\xcc"

    def test_extract_database(self):
        handshake = self._build_handshake("root", b"\x01", database="production")
        username, auth_data, db = _parse_handshake_response(handshake)
        assert db == "production"

    def test_too_short_returns_none(self):
        username, auth_data, db = _parse_handshake_response(b"\x00" * 10)
        assert username is None


class TestMySQLConnectionFlow:
    @pytest.mark.asyncio
    async def test_reject_mode(self):
        proto = MySQLProtocol()
        emitter = AsyncMock()
        emitter.emit = AsyncMock()
        config = {"auth_mode": "reject"}

        handshake_payload = self._build_handshake("admin", b"\x01\x02\x03")
        handshake_packet = _make_packet(1, handshake_payload)

        reader = AsyncMock()
        reader.readexactly = AsyncMock(
            side_effect=[
                handshake_packet[:4],
                handshake_payload,
            ]
        )

        async def readexactly_side_effect(n):
            if n == 4:
                length = len(handshake_payload)
                return struct.pack("<I", length)[:3] + bytes([1])
            return handshake_payload

        reader.readexactly = AsyncMock(side_effect=readexactly_side_effect)

        written = bytearray()
        writer = MagicMock()
        writer.get_extra_info = MagicMock(return_value=("10.0.0.1", 54321))
        writer.write = MagicMock(side_effect=lambda d: written.extend(d))
        writer.drain = AsyncMock()
        writer.close = MagicMock()
        writer.wait_closed = AsyncMock()

        await proto.handle_connection(reader, writer, emitter, config)

        assert emitter.emit.call_count >= 2
        event_types = [call.args[0] for call in emitter.emit.call_args_list]
        assert "connection" in event_types
        assert "auth.attempt" in event_types

        assert b"\xff" in written

    @pytest.mark.asyncio
    async def test_selective_mode_query(self):
        proto = MySQLProtocol()
        emitter = AsyncMock()
        emitter.emit = AsyncMock()
        config = {"auth_mode": "selective"}

        handshake_payload = self._build_handshake("admin", b"\x01\x02")

        query_text = "SHOW DATABASES"
        query_payload = bytes([COM_QUERY]) + query_text.encode("utf-8")

        quit_payload = bytes([COM_QUIT])

        call_count = [0]
        packets = [
            (struct.pack("<I", len(handshake_payload))[:3] + bytes([1]), handshake_payload),
            (struct.pack("<I", len(query_payload))[:3] + bytes([0]), query_payload),
            (struct.pack("<I", len(quit_payload))[:3] + bytes([0]), quit_payload),
        ]

        async def readexactly_side_effect(n):
            idx = call_count[0] // 2
            part = call_count[0] % 2
            call_count[0] += 1
            if idx < len(packets):
                return packets[idx][part]
            raise asyncio.IncompleteReadError(b"", n)

        reader = AsyncMock()
        reader.readexactly = AsyncMock(side_effect=readexactly_side_effect)

        written = bytearray()
        writer = MagicMock()
        writer.get_extra_info = MagicMock(return_value=("10.0.0.2", 54322))
        writer.write = MagicMock(side_effect=lambda d: written.extend(d))
        writer.drain = AsyncMock()
        writer.close = MagicMock()
        writer.wait_closed = AsyncMock()

        await proto.handle_connection(reader, writer, emitter, config)

        event_types = [call.args[0] for call in emitter.emit.call_args_list]
        assert "command.exec" in event_types

    def _build_handshake(self, username, auth_data, database=None):
        payload = bytearray()
        capabilities = CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH
        payload.extend(struct.pack("<I", capabilities))
        payload.extend(struct.pack("<I", 1024 * 1024))
        payload.append(0x21)
        payload.extend(b"\x00" * 23)
        payload.extend(username.encode("utf-8"))
        payload.append(0x00)
        payload.append(len(auth_data))
        payload.extend(auth_data)
        if database:
            payload.extend(database.encode("utf-8"))
            payload.append(0x00)
        return bytes(payload)
