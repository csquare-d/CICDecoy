import hashlib
import hmac
import json
import logging
import os
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger("cicdecoy.canarytokens.webhook")

router = APIRouter(prefix="/api/webhook")

NATS_SUBJECT = "cicdecoy.honeytoken.external_trigger"


def _verify_hmac(payload_bytes: bytes, signature: str, secret: str) -> bool:
    expected = hmac.new(secret.encode(), payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def parse_memo(memo: str) -> dict:
    parts = memo.split(":", 2)
    result = {
        "decoy_name": parts[0] if len(parts) > 0 else "",
        "session_id": parts[1] if len(parts) > 1 else "",
        "file_path": parts[2] if len(parts) > 2 else "",
    }
    return result


def build_trigger_event(payload: dict) -> dict:
    memo_str = payload.get("memo", "")
    memo_parsed = parse_memo(memo_str)

    additional = payload.get("additional_data", {})

    return {
        "event_type": "honeytoken.external_trigger",
        "severity": "critical",
        "timestamp": payload.get("time", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        "token_type": payload.get("token_type", ""),
        "channel": payload.get("channel", ""),
        "manage_url": payload.get("manage_url", ""),
        "memo_raw": memo_str,
        "decoy_name": memo_parsed["decoy_name"],
        "session_id": memo_parsed["session_id"],
        "file_path": memo_parsed["file_path"],
        "source_ip": additional.get("src_ip", ""),
        "user_agent": additional.get("useragent", ""),
        "referer": additional.get("referer", ""),
        "location": additional.get("location", ""),
        "mitre_techniques": [
            {
                "technique_id": "T1552.001",
                "technique_name": "Credentials In Files",
                "tactic": "credential-access",
            },
            {
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "tactic": "defense-evasion",
            },
        ],
    }


_nats_connection = None


def set_nats_connection(nc, js=None):
    global _nats_connection
    _nats_connection = {"nc": nc, "js": js}


async def _publish_to_nats(event: dict) -> None:
    if _nats_connection is None:
        logger.warning("NATS connection not configured for webhook receiver")
        return

    payload_bytes = json.dumps(event, default=str).encode()
    js = _nats_connection.get("js")
    nc = _nats_connection.get("nc")

    if js:
        await js.publish(NATS_SUBJECT, payload_bytes)
    elif nc:
        await nc.publish(NATS_SUBJECT, payload_bytes)

    logger.info(
        "Published external trigger event to %s for decoy=%s session=%s",
        NATS_SUBJECT,
        event.get("decoy_name", ""),
        event.get("session_id", ""),
    )


@router.post("/canarytoken")
async def canarytoken_triggered(request: Request) -> dict:
    body_bytes = await request.body()

    webhook_secret = os.environ.get("CANARYTOKENS_WEBHOOK_SECRET", "")
    if webhook_secret:
        signature = request.headers.get("X-Canarytoken-Hmac", "")
        if not signature or not _verify_hmac(body_bytes, signature, webhook_secret):
            logger.warning(
                "Webhook HMAC validation failed from %s",
                request.client.host if request.client else "unknown",
            )
            return JSONResponse(
                status_code=401,
                content={"status": "error", "detail": "Invalid HMAC signature"},
            )

    try:
        payload = json.loads(body_bytes)
    except (json.JSONDecodeError, ValueError):
        return JSONResponse(
            status_code=400,
            content={"status": "error", "detail": "Invalid JSON payload"},
        )

    event = build_trigger_event(payload)

    await _publish_to_nats(event)

    logger.info(
        "Canarytoken triggered: type=%s decoy=%s session=%s src_ip=%s",
        event.get("token_type", ""),
        event.get("decoy_name", ""),
        event.get("session_id", ""),
        event.get("source_ip", ""),
    )

    return {"status": "ok", "event_type": "honeytoken.external_trigger"}
