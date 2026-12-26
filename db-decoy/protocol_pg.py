import asyncio
import hashlib
import logging
import os
import re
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

logger = logging.getLogger("cicdecoy.db.postgres")

PG_SERVER_VERSION = "16.2"
CONNECTION_TIMEOUT = 300
MAX_MESSAGE_SIZE = 16 * 1024 * 1024


def _fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _pg_message(msg_type, payload):
    length = len(payload) + 4
    return msg_type.encode("ascii") + struct.pack("!I", length) + payload


def _pg_error_response(severity, code, message):
    payload = bytearray()
    payload.extend(b"S")
    payload.extend(severity.encode("utf-8"))
    payload.append(0)
    payload.extend(b"C")
    payload.extend(code.encode("utf-8"))
    payload.append(0)
    payload.extend(b"M")
    payload.extend(message.encode("utf-8"))
    payload.append(0)
    payload.append(0)
    return _pg_message("E", bytes(payload))


def _pg_auth_md5(salt):
    payload = struct.pack("!I", 5) + salt
    return _pg_message("R", payload)


def _pg_auth_cleartext():
    payload = struct.pack("!I", 3)
    return _pg_message("R", payload)


def _pg_auth_ok():
    payload = struct.pack("!I", 0)
    return _pg_message("R", payload)


def _pg_parameter_status(name, value):
    payload = name.encode("utf-8") + b"\x00" + value.encode("utf-8") + b"\x00"
    return _pg_message("S", payload)


def _pg_ready_for_query(status=b"I"):
    return _pg_message("Z", status)


def _pg_row_description(columns):
    payload = bytearray()
    payload.extend(struct.pack("!H", len(columns)))
    for col in columns:
        payload.extend(col.encode("utf-8"))
        payload.append(0)
        payload.extend(struct.pack("!I", 0))
        payload.extend(struct.pack("!H", 0))
        payload.extend(struct.pack("!I", 25))
        payload.extend(struct.pack("!H", -1 & 0xFFFF))
        payload.extend(struct.pack("!I", -1 & 0xFFFFFFFF))
        payload.extend(struct.pack("!H", 0))
    return _pg_message("T", bytes(payload))


def _pg_data_row(values):
    payload = bytearray()
    payload.extend(struct.pack("!H", len(values)))
    for val in values:
        if val is None:
            payload.extend(struct.pack("!i", -1))
        else:
            encoded = str(val).encode("utf-8")
            payload.extend(struct.pack("!I", len(encoded)))
            payload.extend(encoded)
    return _pg_message("D", bytes(payload))


def _pg_command_complete(tag):
    payload = tag.encode("utf-8") + b"\x00"
    return _pg_message("C", payload)


def _parse_startup_message(data):
    if len(data) < 4:
        return None, None, {}
    version = struct.unpack("!I", data[:4])[0]
    major = version >> 16
    minor = version & 0xFFFF

    if major == 1234 and minor == 5679:
        return "ssl_request", None, {}

    params = {}
    offset = 4
    while offset < len(data) - 1:
        end = data.index(b"\x00", offset)
        key = data[offset:end].decode("utf-8", errors="replace")
        offset = end + 1
        if not key:
            break
        end = data.index(b"\x00", offset)
        value = data[offset:end].decode("utf-8", errors="replace")
        offset = end + 1
        params[key] = value

    return "startup", params.get("user"), params


class PostgresProtocol:
    async def handle_connection(self, reader, writer, emitter, config):
        session_id = str(uuid.uuid4())
        peer = writer.get_extra_info("peername")
        source_ip = peer[0] if peer else "unknown"
        source_port = peer[1] if peer and len(peer) > 1 else 0
        start_time = time.monotonic()

        CONNECTIONS_TOTAL.labels(protocol="postgres").inc()
        ACTIVE_SESSIONS.labels(protocol="postgres").inc()

        try:
            await emitter.emit(
                "connection",
                session_id,
                source_ip,
                {"source_port": source_port, "protocol": "postgres"},
                protocol="postgres",
            )

            header = await asyncio.wait_for(reader.readexactly(4), timeout=CONNECTION_TIMEOUT)
            msg_len = struct.unpack("!I", header)[0]
            if msg_len < 4 or msg_len > MAX_MESSAGE_SIZE:
                return

            body = await asyncio.wait_for(reader.readexactly(msg_len - 4), timeout=CONNECTION_TIMEOUT)

            msg_type, username, params = _parse_startup_message(body)

            if msg_type == "ssl_request":
                writer.write(b"N")
                await writer.drain()
                header = await asyncio.wait_for(reader.readexactly(4), timeout=CONNECTION_TIMEOUT)
                msg_len = struct.unpack("!I", header)[0]
                if msg_len < 4 or msg_len > MAX_MESSAGE_SIZE:
                    return
                body = await asyncio.wait_for(reader.readexactly(msg_len - 4), timeout=CONNECTION_TIMEOUT)
                msg_type, username, params = _parse_startup_message(body)

            if msg_type != "startup" or not username:
                return

            database = params.get("database", username)

            auth_mode_config = config.get("pg_auth_mode", "cleartext")
            salt = os.urandom(4)

            if auth_mode_config == "md5":
                writer.write(_pg_auth_md5(salt))
            else:
                writer.write(_pg_auth_cleartext())
            await writer.drain()

            msg_header = await asyncio.wait_for(reader.readexactly(5), timeout=CONNECTION_TIMEOUT)
            msg_type_byte = chr(msg_header[0])
            msg_len = struct.unpack("!I", msg_header[1:5])[0]
            if msg_type_byte != "p" or msg_len < 4 or msg_len > MAX_MESSAGE_SIZE:
                return

            password_data = await asyncio.wait_for(reader.readexactly(msg_len - 4), timeout=CONNECTION_TIMEOUT)
            password = password_data.rstrip(b"\x00").decode("utf-8", errors="replace")

            auth_fingerprint = _fingerprint(password)

            await emitter.emit(
                "auth.attempt",
                session_id,
                source_ip,
                {
                    "source_port": source_port,
                    "username": username,
                    "password_hash": auth_fingerprint,
                    "database": database,
                    "protocol": "postgres",
                    "client_params": {k: v for k, v in params.items() if k not in ("user", "database")},
                },
                severity="medium",
                protocol="postgres",
            )

            CREDENTIALS_CAPTURED.labels(protocol="postgres").inc()
            AUTH_ATTEMPTS.labels(protocol="postgres", result="attempt").inc()

            auth_mode = config.get("auth_mode", "reject")
            if auth_mode == "selective":
                writer.write(_pg_auth_ok())
                writer.write(_pg_parameter_status("server_version", PG_SERVER_VERSION))
                writer.write(_pg_parameter_status("server_encoding", "UTF8"))
                writer.write(_pg_parameter_status("client_encoding", "UTF8"))
                writer.write(_pg_ready_for_query())
                await writer.drain()
                AUTH_ATTEMPTS.labels(protocol="postgres", result="success").inc()

                engine = FakeSchemaEngine()
                engine.use_database(database if database in engine.schema["databases"] else engine.current_db)

                await self._query_loop(reader, writer, engine, emitter, session_id, source_ip, source_port, username)
            else:
                writer.write(
                    _pg_error_response("FATAL", "28P01", f'password authentication failed for user "{username}"')
                )
                await writer.drain()
                AUTH_ATTEMPTS.labels(protocol="postgres", result="failed").inc()

        except (TimeoutError, asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        except Exception as exc:
            logger.debug("PostgreSQL session error: %s", exc)
        finally:
            duration = time.monotonic() - start_time
            SESSION_DURATION.observe(duration)
            ACTIVE_SESSIONS.labels(protocol="postgres").dec()
            await emitter.emit(
                "session.closed",
                session_id,
                source_ip,
                {"source_port": source_port, "duration": round(duration, 2), "protocol": "postgres"},
                protocol="postgres",
            )
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _query_loop(self, reader, writer, engine, emitter, session_id, source_ip, source_port, username):
        while True:
            try:
                msg_header = await asyncio.wait_for(reader.readexactly(5), timeout=CONNECTION_TIMEOUT)
            except (TimeoutError, asyncio.IncompleteReadError):
                break

            msg_type = chr(msg_header[0])
            msg_len = struct.unpack("!I", msg_header[1:5])[0]

            if msg_len < 4 or msg_len > MAX_MESSAGE_SIZE:
                break

            body = await asyncio.wait_for(reader.readexactly(msg_len - 4), timeout=CONNECTION_TIMEOUT)

            if msg_type == "X":
                break

            if msg_type == "Q":
                query = body.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
                if not query:
                    writer.write(_pg_command_complete("SELECT 0"))
                    writer.write(_pg_ready_for_query())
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

                pg_meta = re.match(r"^\\(\w+)", query)
                if pg_meta:
                    cmd = pg_meta.group(1)
                    if cmd == "l":
                        query_type = "show"
                    elif cmd in ("dt", "d"):
                        query_type = "describe"

                QUERIES_TOTAL.labels(protocol="postgres", query_type=query_type).inc()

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
                        "protocol": "postgres",
                        "username": username,
                    },
                    severity=severity,
                    protocol="postgres",
                )

                result, error = self._execute_pg_query(query, engine, username)
                if error:
                    writer.write(_pg_error_response("ERROR", "42P01", error))
                    writer.write(_pg_ready_for_query())
                elif result and result[0]:
                    columns, rows = result
                    writer.write(_pg_row_description(columns))
                    for row in rows:
                        writer.write(_pg_data_row(row))
                    tag = f"SELECT {len(rows)}"
                    writer.write(_pg_command_complete(tag))
                    writer.write(_pg_ready_for_query())
                else:
                    writer.write(_pg_command_complete("OK"))
                    writer.write(_pg_ready_for_query())
                await writer.drain()
            else:
                writer.write(_pg_error_response("ERROR", "0A000", "Unsupported message type"))
                writer.write(_pg_ready_for_query())
                await writer.drain()

    def _execute_pg_query(self, query, engine, username):
        q = query.strip()

        if q == "\\l":
            return (engine.pg_list_databases()), None

        m = re.match(r"^\\d\s+(\w+)", q)
        if m:
            return engine.pg_describe_table(m.group(1).lower())

        if q == "\\dt":
            return (engine.show_tables()), None

        q_upper = q.upper()
        if q_upper.startswith("SELECT VERSION()"):
            return (["version()"], [[f"PostgreSQL {PG_SERVER_VERSION}"]]), None

        if q_upper.startswith("SELECT CURRENT_USER"):
            return (["current_user"], [[username]]), None

        return engine.execute_query(q, username)
