import asyncio
import hashlib
import logging
import os
import struct
import time
import uuid

from fake_schema import SENSITIVE_TABLES, FakeSchemaEngine, classify_severity
from metrics import (
    ACTIVE_SESSIONS,
    AUTH_ATTEMPTS,
    CONNECTIONS_TOTAL,
    CREDENTIALS_CAPTURED,
    QUERIES_TOTAL,
    SESSION_DURATION,
)

logger = logging.getLogger("cicdecoy.db.mysql")

PROTOCOL_VERSION = 10
SERVER_VERSION = "8.0.36-MySQL Community Server"
CHARSET_UTF8 = 0x21
STATUS_AUTOCOMMIT = 0x0002
CLIENT_SECURE_CONNECTION = 0x00008000
CLIENT_PLUGIN_AUTH = 0x00080000
AUTH_PLUGIN = "mysql_native_password"

COM_QUIT = 0x01
COM_QUERY = 0x03

MAX_PACKET_SIZE = 16 * 1024 * 1024
CONNECTION_TIMEOUT = 300


def _fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _make_greeting_packet(connection_id, salt):
    payload = bytearray()
    payload.append(PROTOCOL_VERSION)
    payload.extend(SERVER_VERSION.encode("ascii"))
    payload.append(0x00)
    payload.extend(struct.pack("<I", connection_id))
    payload.extend(salt[:8])
    payload.append(0x00)
    capability_lower = (CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH | 0x0000FFFF) & 0xFFFF
    payload.extend(struct.pack("<H", capability_lower))
    payload.append(CHARSET_UTF8)
    payload.extend(struct.pack("<H", STATUS_AUTOCOMMIT))
    capability_upper = ((CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH) >> 16) & 0xFFFF
    payload.extend(struct.pack("<H", capability_upper))
    payload.append(len(salt) + 1)
    payload.extend(b"\x00" * 10)
    payload.extend(salt[8:])
    payload.append(0x00)
    payload.extend(AUTH_PLUGIN.encode("ascii"))
    payload.append(0x00)
    return payload


def _make_packet(sequence_id, payload):
    length = len(payload)
    header = struct.pack("<I", length)[:3] + bytes([sequence_id])
    return header + payload


def _make_ok_packet(sequence_id, affected_rows=0, last_insert_id=0):
    payload = bytearray()
    payload.append(0x00)
    payload.append(affected_rows)
    payload.append(last_insert_id)
    payload.extend(struct.pack("<H", STATUS_AUTOCOMMIT))
    payload.extend(struct.pack("<H", 0))
    return _make_packet(sequence_id, payload)


def _make_err_packet(sequence_id, error_code, message, sql_state="HY000"):
    payload = bytearray()
    payload.append(0xFF)
    payload.extend(struct.pack("<H", error_code))
    payload.append(0x23)
    payload.extend(sql_state.encode("ascii"))
    payload.extend(message.encode("utf-8"))
    return _make_packet(sequence_id, payload)


def _make_eof_packet(sequence_id):
    payload = bytearray()
    payload.append(0xFE)
    payload.extend(struct.pack("<H", 0))
    payload.extend(struct.pack("<H", STATUS_AUTOCOMMIT))
    return _make_packet(sequence_id, payload)


def _encode_length_encoded_int(val):
    if val < 251:
        return bytes([val])
    if val < 2**16:
        return b"\xfc" + struct.pack("<H", val)
    if val < 2**24:
        return b"\xfd" + struct.pack("<I", val)[:3]
    return b"\xfe" + struct.pack("<Q", val)


def _encode_length_encoded_string(s):
    encoded = str(s).encode("utf-8")
    return _encode_length_encoded_int(len(encoded)) + encoded


def _make_result_set(sequence_id, columns, rows):
    packets = bytearray()
    col_count_payload = _encode_length_encoded_int(len(columns))
    packets.extend(_make_packet(sequence_id, col_count_payload))
    sequence_id += 1

    for col in columns:
        col_def = bytearray()
        col_def.extend(_encode_length_encoded_string("def"))
        col_def.extend(_encode_length_encoded_string(""))
        col_def.extend(_encode_length_encoded_string(""))
        col_def.extend(_encode_length_encoded_string(""))
        col_def.extend(_encode_length_encoded_string(col))
        col_def.extend(_encode_length_encoded_string(""))
        col_def.extend(b"\x0c")
        col_def.extend(struct.pack("<H", CHARSET_UTF8))
        col_def.extend(struct.pack("<I", 255))
        col_def.append(0xFD)
        col_def.extend(struct.pack("<H", 0))
        col_def.append(0x00)
        col_def.extend(b"\x00\x00")
        packets.extend(_make_packet(sequence_id, col_def))
        sequence_id += 1

    packets.extend(_make_eof_packet(sequence_id))
    sequence_id += 1

    for row in rows:
        row_payload = bytearray()
        for val in row:
            if val is None:
                row_payload.append(0xFB)
            else:
                row_payload.extend(_encode_length_encoded_string(val))
        packets.extend(_make_packet(sequence_id, row_payload))
        sequence_id += 1

    packets.extend(_make_eof_packet(sequence_id))
    return bytes(packets)


async def _read_packet(reader):
    header = await asyncio.wait_for(reader.readexactly(4), timeout=CONNECTION_TIMEOUT)
    length = header[0] | (header[1] << 8) | (header[2] << 16)
    sequence_id = header[3]
    if length > MAX_PACKET_SIZE:
        raise ValueError("Packet too large")
    payload = await asyncio.wait_for(reader.readexactly(length), timeout=CONNECTION_TIMEOUT)
    return sequence_id, payload


def _parse_handshake_response(payload):
    if len(payload) < 32:
        return None, None, None
    capabilities = struct.unpack("<I", payload[:4])[0]
    offset = 32
    username_end = payload.index(b"\x00", offset)
    username = payload[offset:username_end].decode("utf-8", errors="replace")
    offset = username_end + 1

    auth_data = b""
    if capabilities & CLIENT_SECURE_CONNECTION:
        if offset < len(payload):
            auth_len = payload[offset]
            offset += 1
            auth_data = payload[offset : offset + auth_len]
            offset += auth_len
    else:
        auth_end = payload.index(b"\x00", offset) if offset < len(payload) else offset
        auth_data = payload[offset:auth_end]

    database = None
    if offset < len(payload) and payload[offset : offset + 1] != b"\x00":
        try:
            db_end = payload.index(b"\x00", offset)
            database = payload[offset:db_end].decode("utf-8", errors="replace")
        except ValueError:
            pass

    return username, auth_data, database


class MySQLProtocol:
    def __init__(self):
        self._connection_counter = 0

    async def handle_connection(self, reader, writer, emitter, config):
        self._connection_counter += 1
        connection_id = self._connection_counter
        session_id = str(uuid.uuid4())
        peer = writer.get_extra_info("peername")
        source_ip = peer[0] if peer else "unknown"
        source_port = peer[1] if peer and len(peer) > 1 else 0
        start_time = time.monotonic()

        CONNECTIONS_TOTAL.labels(protocol="mysql").inc()
        ACTIVE_SESSIONS.labels(protocol="mysql").inc()

        try:
            await emitter.emit(
                "connection",
                session_id,
                source_ip,
                {"source_port": source_port, "protocol": "mysql"},
                protocol="mysql",
            )

            salt = os.urandom(20)
            greeting = _make_greeting_packet(connection_id, salt)
            writer.write(_make_packet(0, greeting))
            await writer.drain()

            seq_id, handshake_data = await _read_packet(reader)
            username, auth_data, database = _parse_handshake_response(handshake_data)
            if username is None:
                return

            auth_fingerprint = _fingerprint(auth_data.hex()) if auth_data else ""

            await emitter.emit(
                "auth.attempt",
                session_id,
                source_ip,
                {
                    "source_port": source_port,
                    "username": username,
                    "password_hash": auth_fingerprint,
                    "database": database or "",
                    "protocol": "mysql",
                    "auth_plugin": AUTH_PLUGIN,
                },
                severity="medium",
                protocol="mysql",
            )

            CREDENTIALS_CAPTURED.labels(protocol="mysql").inc()
            AUTH_ATTEMPTS.labels(protocol="mysql", result="attempt").inc()

            auth_mode = config.get("auth_mode", "reject")
            if auth_mode == "selective":
                writer.write(_make_ok_packet(seq_id + 1))
                await writer.drain()
                AUTH_ATTEMPTS.labels(protocol="mysql", result="success").inc()

                engine = FakeSchemaEngine()
                if database:
                    engine.use_database(database)

                await self._query_loop(reader, writer, engine, emitter, session_id, source_ip, source_port, username)
            else:
                writer.write(
                    _make_err_packet(
                        seq_id + 1,
                        1045,
                        f"Access denied for user '{username}'@'{source_ip}'",
                        "28000",
                    )
                )
                await writer.drain()
                AUTH_ATTEMPTS.labels(protocol="mysql", result="failed").inc()

        except (TimeoutError, asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            logger.debug("MySQL session error: %s", exc)
        finally:
            duration = time.monotonic() - start_time
            SESSION_DURATION.observe(duration)
            ACTIVE_SESSIONS.labels(protocol="mysql").dec()
            await emitter.emit(
                "session.closed",
                session_id,
                source_ip,
                {"source_port": source_port, "duration": round(duration, 2), "protocol": "mysql"},
                protocol="mysql",
            )
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _query_loop(self, reader, writer, engine, emitter, session_id, source_ip, source_port, username):
        while True:
            try:
                seq_id, payload = await _read_packet(reader)
            except (TimeoutError, asyncio.IncompleteReadError):
                break

            if not payload:
                break

            command = payload[0]

            if command == COM_QUIT:
                break

            if command == COM_QUERY:
                query = payload[1:].decode("utf-8", errors="replace").strip()
                if not query:
                    writer.write(_make_ok_packet(0))
                    await writer.drain()
                    continue

                severity = classify_severity(query)
                event_type = "command.exec"

                query_upper = query.upper()
                query_type = "other"
                for kw in [
                    "SELECT",
                    "INSERT",
                    "UPDATE",
                    "DELETE",
                    "SHOW",
                    "DESCRIBE",
                    "DESC",
                    "USE",
                    "SET",
                    "DROP",
                    "TRUNCATE",
                ]:
                    if query_upper.startswith(kw):
                        query_type = kw.lower()
                        break

                QUERIES_TOTAL.labels(protocol="mysql", query_type=query_type).inc()

                lower_query = query.lower()
                is_sensitive_access = any(t in lower_query for t in SENSITIVE_TABLES)
                if is_sensitive_access:
                    event_type = "file.access"

                await emitter.emit(
                    event_type,
                    session_id,
                    source_ip,
                    {
                        "source_port": source_port,
                        "query": query[:4096],
                        "query_type": query_type,
                        "protocol": "mysql",
                        "username": username,
                    },
                    severity=severity,
                    protocol="mysql",
                )

                result, error = engine.execute_query(query, username)
                if error:
                    writer.write(_make_err_packet(0, 1064, error))
                elif result and result[0]:
                    columns, rows = result
                    writer.write(_make_result_set(0, columns, rows))
                else:
                    writer.write(_make_ok_packet(0))
                await writer.drain()
            else:
                writer.write(_make_err_packet(0, 1047, "Unknown command"))
                await writer.drain()
