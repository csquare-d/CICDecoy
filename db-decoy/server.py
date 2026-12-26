import asyncio
import logging
import os
import signal
import sys

from emitter import EventEmitter
from prometheus_client import start_http_server
from protocol_mysql import MySQLProtocol
from protocol_pg import PostgresProtocol

logger = logging.getLogger("cicdecoy.db")


def _load_config():
    return {
        "decoy_name": os.environ.get("DECOY_NAME", "db-decoy"),
        "decoy_tier": os.environ.get("DECOY_TIER", "2"),
        "nats_url": os.environ.get("NATS_URL", "nats://nats:4222"),
        "mysql_port": int(os.environ.get("MYSQL_PORT", "3306")),
        "postgres_port": int(os.environ.get("POSTGRES_PORT", "5432")),
        "metrics_port": int(os.environ.get("METRICS_PORT", "9093")),
        "auth_mode": os.environ.get("AUTH_MODE", "selective"),
        "pg_auth_mode": os.environ.get("PG_AUTH_MODE", "cleartext"),
        "log_level": os.environ.get("LOG_LEVEL", "INFO"),
    }


async def main():
    config = _load_config()

    logging.basicConfig(
        level=getattr(logging, config["log_level"].upper(), logging.INFO),
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )

    start_http_server(config["metrics_port"])
    logger.info("Prometheus metrics on :%d", config["metrics_port"])

    emitter = EventEmitter(
        decoy_name=config["decoy_name"],
        decoy_tier=config["decoy_tier"],
        nats_url=config["nats_url"],
    )
    await emitter.connect()

    mysql_proto = MySQLProtocol()
    pg_proto = PostgresProtocol()

    async def mysql_handler(reader, writer):
        await mysql_proto.handle_connection(reader, writer, emitter, config)

    async def pg_handler(reader, writer):
        await pg_proto.handle_connection(reader, writer, emitter, config)

    mysql_server = await asyncio.start_server(
        mysql_handler,
        "0.0.0.0",
        config["mysql_port"],
    )
    logger.info("MySQL decoy listening on :%d", config["mysql_port"])

    pg_server = await asyncio.start_server(
        pg_handler,
        "0.0.0.0",
        config["postgres_port"],
    )
    logger.info("PostgreSQL decoy listening on :%d", config["postgres_port"])

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop_event.set)

    await stop_event.wait()

    logger.info("Shutting down")
    mysql_server.close()
    pg_server.close()
    await mysql_server.wait_closed()
    await pg_server.wait_closed()
    await emitter.close()


if __name__ == "__main__":
    asyncio.run(main())
