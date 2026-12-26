import asyncio
import os
import struct
import sys
from unittest.mock import AsyncMock, MagicMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "db-decoy"))

from protocol_pg import (
    PostgresProtocol,
    _parse_startup_message,
    _pg_auth_cleartext,
    _pg_auth_md5,
    _pg_auth_ok,
    _pg_command_complete,
    _pg_data_row,
    _pg_error_response,
    _pg_message,
    _pg_parameter_status,
    _pg_ready_for_query,
    _pg_row_description,
)


class TestStartupMessageParsing:
    def _build_startup(self, user, database=None, **extra):
        params = bytearray()
        params.extend(struct.pack("!I", 0x00030000))
        params.extend(b"user\x00")
        params.extend(user.encode("utf-8"))
        params.append(0)
        if database:
            params.extend(b"database\x00")
            params.extend(database.encode("utf-8"))
            params.append(0)
        for k, v in extra.items():
            params.extend(k.encode("utf-8"))
            params.append(0)
            params.extend(v.encode("utf-8"))
            params.append(0)
        params.append(0)
        return bytes(params)

    def test_parse_basic_startup(self):
        data = self._build_startup("postgres")
        msg_type, username, params = _parse_startup_message(data)
        assert msg_type == "startup"
        assert username == "postgres"

    def test_parse_with_database(self):
        data = self._build_startup("admin", database="production")
        msg_type, username, params = _parse_startup_message(data)
        assert username == "admin"
        assert params["database"] == "production"

    def test_parse_ssl_request(self):
        data = struct.pack("!I", (1234 << 16) | 5679)
        msg_type, username, params = _parse_startup_message(data)
        assert msg_type == "ssl_request"

    def test_parse_extra_params(self):
        data = self._build_startup("user1", application_name="psql")
        msg_type, username, params = _parse_startup_message(data)
        assert params.get("application_name") == "psql"


class TestPgMessageConstruction:
    def test_message_format(self):
        msg = _pg_message("R", b"\x00\x00\x00\x00")
        assert msg[0:1] == b"R"
        length = struct.unpack("!I", msg[1:5])[0]
        assert length == 8

    def test_auth_cleartext(self):
        msg = _pg_auth_cleartext()
        assert msg[0:1] == b"R"
        auth_type = struct.unpack("!I", msg[5:9])[0]
        assert auth_type == 3

    def test_auth_md5(self):
        salt = b"\x01\x02\x03\x04"
        msg = _pg_auth_md5(salt)
        assert msg[0:1] == b"R"
        auth_type = struct.unpack("!I", msg[5:9])[0]
        assert auth_type == 5
        assert msg[9:13] == salt

    def test_auth_ok(self):
        msg = _pg_auth_ok()
        auth_type = struct.unpack("!I", msg[5:9])[0]
        assert auth_type == 0

    def test_error_response(self):
        msg = _pg_error_response("FATAL", "28P01", "auth failed")
        assert msg[0:1] == b"E"
        assert b"FATAL" in msg
        assert b"28P01" in msg
        assert b"auth failed" in msg

    def test_parameter_status(self):
        msg = _pg_parameter_status("server_version", "16.2")
        assert msg[0:1] == b"S"
        assert b"server_version" in msg
        assert b"16.2" in msg

    def test_ready_for_query(self):
        msg = _pg_ready_for_query()
        assert msg[0:1] == b"Z"

    def test_row_description(self):
        msg = _pg_row_description(["id", "name"])
        assert msg[0:1] == b"T"
        col_count = struct.unpack("!H", msg[5:7])[0]
        assert col_count == 2

    def test_data_row(self):
        msg = _pg_data_row(["hello", "world"])
        assert msg[0:1] == b"D"

    def test_data_row_null(self):
        msg = _pg_data_row([None, "value"])
        assert msg[0:1] == b"D"
        col_count = struct.unpack("!H", msg[5:7])[0]
        assert col_count == 2

    def test_command_complete(self):
        msg = _pg_command_complete("SELECT 5")
        assert msg[0:1] == b"C"
        assert b"SELECT 5" in msg


class TestPostgresConnectionFlow:
    def _build_startup_bytes(self, user, database=None):
        params = bytearray()
        params.extend(struct.pack("!I", 0x00030000))
        params.extend(b"user\x00")
        params.extend(user.encode("utf-8"))
        params.append(0)
        if database:
            params.extend(b"database\x00")
            params.extend(database.encode("utf-8"))
            params.append(0)
        params.append(0)
        return bytes(params)

    @pytest.mark.asyncio
    async def test_cleartext_auth_reject(self):
        proto = PostgresProtocol()
        emitter = AsyncMock()
        emitter.emit = AsyncMock()
        config = {"auth_mode": "reject", "pg_auth_mode": "cleartext"}

        startup_body = self._build_startup_bytes("attacker", "production")
        startup_header = struct.pack("!I", len(startup_body) + 4)

        password_body = b"secret123\x00"
        password_msg = b"p" + struct.pack("!I", len(password_body) + 4) + password_body

        call_count = [0]
        reads = [
            startup_header,
            startup_body,
            password_msg[:5],
            password_body,
        ]

        async def readexactly_side_effect(n):
            idx = call_count[0]
            call_count[0] += 1
            if idx < len(reads):
                return reads[idx]
            raise asyncio.IncompleteReadError(b"", n)

        reader = AsyncMock()
        reader.readexactly = AsyncMock(side_effect=readexactly_side_effect)

        written = bytearray()
        writer = MagicMock()
        writer.get_extra_info = MagicMock(return_value=("10.0.0.5", 55555))
        writer.write = MagicMock(side_effect=lambda d: written.extend(d))
        writer.drain = AsyncMock()
        writer.close = MagicMock()
        writer.wait_closed = AsyncMock()

        await proto.handle_connection(reader, writer, emitter, config)

        event_types = [call.args[0] for call in emitter.emit.call_args_list]
        assert "connection" in event_types
        assert "auth.attempt" in event_types
        assert b"E" in written

    @pytest.mark.asyncio
    async def test_selective_auth_query(self):
        proto = PostgresProtocol()
        emitter = AsyncMock()
        emitter.emit = AsyncMock()
        config = {"auth_mode": "selective", "pg_auth_mode": "cleartext"}

        startup_body = self._build_startup_bytes("admin", "production")
        startup_header = struct.pack("!I", len(startup_body) + 4)

        password_body = b"password\x00"
        password_msg = b"p" + struct.pack("!I", len(password_body) + 4) + password_body

        query_text = b"SELECT version()\x00"
        query_msg = b"Q" + struct.pack("!I", len(query_text) + 4) + query_text

        terminate_msg = b"X" + struct.pack("!I", 4)

        call_count = [0]
        reads = [
            startup_header,
            startup_body,
            password_msg[:5],
            password_body,
            query_msg[:5],
            query_text,
            terminate_msg[:5],
            b"",
        ]

        async def readexactly_side_effect(n):
            idx = call_count[0]
            call_count[0] += 1
            if idx < len(reads):
                return reads[idx]
            raise asyncio.IncompleteReadError(b"", n)

        reader = AsyncMock()
        reader.readexactly = AsyncMock(side_effect=readexactly_side_effect)

        written = bytearray()
        writer = MagicMock()
        writer.get_extra_info = MagicMock(return_value=("10.0.0.6", 55556))
        writer.write = MagicMock(side_effect=lambda d: written.extend(d))
        writer.drain = AsyncMock()
        writer.close = MagicMock()
        writer.wait_closed = AsyncMock()

        await proto.handle_connection(reader, writer, emitter, config)

        event_types = [call.args[0] for call in emitter.emit.call_args_list]
        assert "command.exec" in event_types
