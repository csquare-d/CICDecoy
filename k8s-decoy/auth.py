import base64
import json
import logging
import re

from fastapi import Request

logger = logging.getLogger("cicdecoy.k8s.auth")

BEARER_RE = re.compile(r"^Bearer\s+(.+)$", re.IGNORECASE)


def extract_auth_info(request: Request) -> dict:
    auth_header = request.headers.get("authorization", "")
    client_cert_cn = request.headers.get("x-ssl-client-cn", "")
    client_cert_org = request.headers.get("x-ssl-client-org", "")

    info = {
        "method": "anonymous",
        "token": None,
        "token_preview": None,
        "jwt_claims": None,
        "cert_cn": None,
        "cert_org": None,
    }

    if auth_header:
        match = BEARER_RE.match(auth_header)
        if match:
            token = match.group(1)
            info["method"] = "bearer_token"
            info["token"] = token
            info["token_preview"] = token[:12] + "..." if len(token) > 12 else token

            jwt_claims = _try_decode_jwt(token)
            if jwt_claims:
                info["method"] = "service_account_token"
                info["jwt_claims"] = jwt_claims

    if client_cert_cn or client_cert_org:
        info["method"] = "client_certificate"
        info["cert_cn"] = client_cert_cn or None
        info["cert_org"] = client_cert_org or None

    return info


def _try_decode_jwt(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = parts[1]
        padding = 4 - len(payload) % 4
        if padding != 4:
            payload += "=" * padding
        decoded = base64.urlsafe_b64decode(payload)
        claims = json.loads(decoded)
        return {
            "sub": claims.get("sub"),
            "iss": claims.get("iss"),
            "aud": claims.get("aud"),
            "exp": claims.get("exp"),
            "namespace": claims.get("kubernetes.io/serviceaccount/namespace"),
            "service_account": claims.get("kubernetes.io/serviceaccount/service-account.name"),
        }
    except Exception:
        return None
